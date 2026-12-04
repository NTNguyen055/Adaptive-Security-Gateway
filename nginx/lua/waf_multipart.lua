-- =============================================================================
-- BOUNDED MULTIPART FORM-DATA PARSER
-- =============================================================================
-- Strict form-data subset: CRLF framing, unique parameters, no transfer encoding.
-- Pure Lua; no request mutation, network, file I/O, regex engine or logging.
local M = {}

local CRLF = "\r\n"
local MAX_BOUNDARY_SIZE = 70
local MAX_PART_HEADER_SIZE = 1024
local MAX_FIELD_NAME_SIZE = 128
local MAX_FILENAME_SIZE = 255

local function trim(value)
    return (value:gsub("^[ \t]+", ""):gsub("[ \t]+$", ""))
end

local function is_token(value)
    return value ~= "" and not value:find("[^A-Za-z0-9!#$%%&'*+.^_`|~%-]")
end

-- Quoted values deliberately exclude escapes and semicolons. The supported
-- field names, boundaries and filenames below do not need either feature.
local function parse_parameters(value)
    local separator = value:find(";", 1, true)
    local kind = trim(separator and value:sub(1, separator - 1) or value):lower()
    local params = {}

    while separator do
        local next_separator = value:find(";", separator + 1, true)
        local segment = trim(value:sub(separator + 1, next_separator and next_separator - 1 or #value))
        local name, raw = segment:match("^([A-Za-z0-9_-]+)[ \t]*=[ \t]*(.-)$")

        if not name then
            return nil
        end

        name = name:lower()

        if params[name] ~= nil then
            return nil
        end

        if raw:sub(1, 1) == '"' then
            raw = raw:match('^"([^"\\%c]*)"$')

            if not raw then
                return nil
            end
        elseif not is_token(raw) then
            return nil
        end

        params[name] = raw
        separator = next_separator
    end

    return kind, params
end

local function get_boundary(content_type)
    local kind, params = parse_parameters(content_type)

    if kind ~= "multipart/form-data" then
        return nil
    end

    for name in pairs(params) do
        if name ~= "boundary" then
            return nil
        end
    end

    local boundary = params.boundary

    if not boundary or #boundary == 0 or #boundary > MAX_BOUNDARY_SIZE
        or boundary:find("[^A-Za-z0-9'()+_,./:=?%-]")
    then
        return nil
    end

    return boundary
end

local function parse_part_headers(raw)
    local headers = {}
    local position = 1

    while position <= #raw do
        local ending = raw:find(CRLF, position, true)
        local line = raw:sub(position, ending and ending - 1 or #raw)
        local name, value = line:match("^([A-Za-z0-9-]+):[ \t]*(.-)$")

        if not name then
            return nil
        end

        name = name:lower()
        value = trim(value)

        if headers[name] or value == "" or value:find("[%c]") then
            return nil
        end

        if name ~= "content-disposition" and name ~= "content-type" then
            return nil
        end

        headers[name] = value
        position = ending and ending + #CRLF or #raw + 1
    end

    if not headers["content-disposition"] then
        return nil
    end

    local kind, params = parse_parameters(headers["content-disposition"])

    if kind ~= "form-data" then
        return nil
    end

    for name in pairs(params) do
        if name ~= "name" and name ~= "filename" then
            return nil
        end
    end

    local name = params.name
    local filename = params.filename

    if not name or #name == 0 or #name > MAX_FIELD_NAME_SIZE
        or name:find("[^A-Za-z0-9_.%-]")
    then
        return nil
    end

    if filename and filename ~= "" then
        -- Reject ambiguous names instead of guessing backend file classification.
        if #filename > MAX_FILENAME_SIZE or not filename:match("^[A-Za-z0-9][A-Za-z0-9_. %-]*$")
            or filename:sub(-1) == " "
        then
            return nil
        end
    end

    local content_type = headers["content-type"]

    if content_type then
        local major, minor = content_type:lower():match("^([^/]+)/([^/]+)$")

        if not major or not is_token(major) or not is_token(minor) or major == "multipart" then
            return nil
        end

        if not filename and content_type:lower() ~= "text/plain" then
            return nil
        end
    end

    return { name = name, filename = filename }
end

-- Return text fields in wire order (duplicates preserved), or nil/status/reason.
-- A complete structure is validated before any returned value is inspected.
function M.parse(body, content_type, limits)
    if type(body) ~= "string" or type(content_type) ~= "string" then
        return nil, 400, "multipart_invalid_input"
    end

    if #body > limits.body then
        return nil, 413, "body_size_exceeded"
    end

    local boundary = get_boundary(content_type)

    if not boundary then
        return nil, 400, "multipart_invalid_boundary"
    end

    local marker = "--" .. boundary
    local position = #marker + 1
    local fields = {}
    local parts = 0

    if body:sub(1, #marker) ~= marker then
        return nil, 400, "multipart_invalid_opening"
    end

    -- Only canonical CRLF delimiters are accepted. No preamble or epilogue.
    while true do
        local suffix = body:sub(position, position + 1)

        if suffix == "--" then
            if body:sub(position + 2) ~= CRLF then
                return nil, 400, "multipart_invalid_closing"
            end

            return fields
        elseif suffix ~= CRLF then
            return nil, 400, "multipart_invalid_delimiter"
        end

        parts = parts + 1

        if parts > limits.parts then
            return nil, 413, "multipart_parts_exceeded"
        end

        local header_start = position + #CRLF
        local header_end = body:find(CRLF .. CRLF, header_start, true)
        local next_marker = body:find(marker, header_start, true)

        if not header_end or not next_marker or next_marker < header_end + 4 then
            return nil, 400, "multipart_invalid_headers"
        end

        if header_end - header_start + 4 > MAX_PART_HEADER_SIZE then
            return nil, 413, "multipart_headers_exceeded"
        end

        local part = parse_part_headers(body:sub(header_start, header_end - 1))

        if not part then
            return nil, 400, "multipart_invalid_part_headers"
        end

        local value_start = header_end + 4

        -- Django versions may recognize bare boundary markers. Reject ambiguous
        -- occurrences rather than interpreting them differently from the backend.
        if next_marker < value_start + #CRLF
            or body:sub(next_marker - #CRLF, next_marker - 1) ~= CRLF
        then
            return nil, 400, "multipart_ambiguous_boundary"
        end

        local value_end = next_marker - #CRLF - 1
        local value_size = value_end - value_start + 1

        if part.filename == nil or part.filename == "" then
            if value_size > limits.value then
                return nil, 413, "value_size_exceeded"
            end

            if part.filename == "" and value_size ~= 0 then
                return nil, 400, "multipart_invalid_empty_filename"
            end

            fields[#fields + 1] = {
                name = part.name,
                value = body:sub(value_start, value_end),
            }
        end

        -- File bytes are neither copied into a field nor passed to detection.
        position = next_marker + #marker
    end
end

return M
