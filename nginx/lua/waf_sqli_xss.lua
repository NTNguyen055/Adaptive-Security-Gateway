local _M = {}

local ngx      = ngx
local re_find  = ngx.re.find
local math_min = math.min
local cjson = require "cjson.safe"  -- Dùng cjson để parse body JSON
local multipart = require "waf_multipart"

-- =============================================================================
-- INSPECTION LIMITS
-- =============================================================================
local MAX_VALUE_SIZE = 8192
local MAX_BODY_SIZE = 1024 * 1024
local MAX_ARGUMENTS = 100
local MAX_HEADERS = 100
local MAX_JSON_DEPTH = 16

local MAX_JSON_NODES = 1024
local MAX_INSPECTED_VALUES = 512
local MAX_INSPECTED_BYTES = 256 * 1024

local MAX_MULTIPART_PARTS = 100

local MULTIPART_LIMITS = {
    body = MAX_BODY_SIZE,
    parts = MAX_MULTIPART_PARTS,
    value = MAX_VALUE_SIZE,
}

-- =============================================================================
-- CREDENTIAL INSPECTION POLICY
-- =============================================================================
local CREDENTIAL_FIELDS = {
    ["/doLogin/"] = {
        password = true,
    },
    ["/doctor/signup/"] = {
        password = true,
    },
    ["/password/"] = {
        old_password = true,
        new_password1 = true,
        new_password2 = true,
    },
    ["/sys-admin-panel/login/"] = {
        password = true,
    },
}

-- =============================================================================
-- JSON DECODER
-- =============================================================================
local json_decoder = cjson.new()

json_decoder.decode_max_depth(MAX_JSON_DEPTH)

-- =============================================================================
-- PATTERNS
-- =============================================================================

-- Các mẫu nhận diện SQL Injection. Việc dùng `[^;]` thay vì `.`
-- giúp Engine không bị sập CPU khi hacker cố tình gửi các chuỗi truy vấn siêu dài để khai thác ReDoS.
local SQLI_PATTERN = table.concat({
    -- SQL statement structure
    [[\bunion\b[^;]{0,20}\bselect\b]],
    [[\bselect\b[^;]{0,30}\bfrom\b]],
    [[\b(?:insert|delete|drop|truncate|update)\b[^;]{0,20}\b(?:into|from|table|set)\b]],

    -- Legacy Boolean SQLi signatures
    [[\bor\b\s+['"]?1['"]?\s*=\s*['"]?1]],
    [[\band\b\s+['"]?1['"]?\s*=\s*['"]?1]],

    -- Context-aware numeric Boolean comparison
    [=[['"]\s*(?:or|and)\s+[0-9]{1,10}\s*=\s*[0-9]{1,10}(?![0-9A-Za-z_.'"])]=],

    -- Leading quote followed by a SQL comment marker
    [[^\s*['"]\s*(?:--\s|#\s|/\*)]],

    -- SQL function and execution signatures
    [[\bsleep\s*\(]],
    [[\bbenchmark\s*\(]],
    [[\bwaitfor\s+delay\b]],
    [[\bload_file\s*\(]],
    [[\binto\s+(?:outfile|dumpfile)\b]],
    [[\bexec(?:ute)?\s*\(]],
    [[\bxp_cmdshell\b]],

    -- Stacked SQL statements
    [[;\s*(?:drop|insert|delete|update)\b]],

    -- Context-aware stacked SELECT statements
    [=[^\s*(?:['"]|[+-]?[0-9]{1,10})\s*;\s*select\s+\S]=],

    -- Context-aware Boolean subqueries and EXISTS predicates
    [=[^\s*(?:['"]|[+-]?[0-9]{1,10})\s*(?:or|and)\b\s+(?:(?:not\s+)?exists\s*)?\(\s*select\s+\S]=],
}, "|")

-- Các mẫu nhận diện Cross-Site Scripting (XSS). Nhắm vào thẻ <script>, iframe, 
-- các hàm Javascript (alert, location) và các Event Handler (onload, onerror).
local XSS_PATTERN = table.concat({
    [[<\s*script\b]],
    [[javascript\s*:]],
    [[vbscript\s*:]],                              
    [[on(?:error|load|click|mouseover|focus|blur|keyup|keydown|submit|change|input|resize|scroll)\s*=]], 
    [[<\s*(?:svg|img|body|input|link|meta|object|embed|iframe|frame|base)\b[^>]*?on\w+\s*=]],
    [[<\s*iframe\b]],
    [[document\s*\.\s*(?:cookie|write|location)]],
    [[window\s*\.\s*(?:location|open)]],
    [[(?:alert|confirm|prompt)\s*\(]],             
    [[&#\s*x?[0-9a-f]+\s*;]],                     
    [[\\u[0-9a-f]{4}]],                            
    [[expression\s*\(]],                           
    [[<\s*style\b[^>]*>.*?(?:expression|javascript)]],
}, "|")

-- =============================================================================
-- NORMALIZE
-- =============================================================================
local function encode_utf8(codepoint)
    if codepoint < 0x20 or codepoint > 0x10FFFF
        or (codepoint >= 0xD800 and codepoint <= 0xDFFF)
    then
        return nil
    end

    if codepoint <= 0x7F then
        return string.char(codepoint)
    elseif codepoint <= 0x7FF then
        return string.char(
            0xC0 + math.floor(codepoint / 0x40),
            0x80 + codepoint % 0x40
        )
    elseif codepoint <= 0xFFFF then
        return string.char(
            0xE0 + math.floor(codepoint / 0x1000),
            0x80 + math.floor(codepoint / 0x40) % 0x40,
            0x80 + codepoint % 0x40
        )
    end

    return string.char(
        0xF0 + math.floor(codepoint / 0x40000),
        0x80 + math.floor(codepoint / 0x1000) % 0x40,
        0x80 + math.floor(codepoint / 0x40) % 0x40,
        0x80 + codepoint % 0x40
    )
end

local function decode_numeric_entity(prefix, digits)
    local original = "&#" .. prefix .. digits .. ";"
    local base = prefix == "" and 10 or 16

    if base == 10 and not digits:match("^[0-9]+$") then
        return original
    end

    -- Bound significant digits before numeric conversion.
    local significant = digits:gsub("^0+", "")
    local max_digits = base == 10 and 7 or 6

    if #significant == 0 or #significant > max_digits then
        return original
    end

    local codepoint = tonumber(significant, base)

    if not codepoint then
        return original
    end

    return encode_utf8(codepoint) or original
end

local function normalize(input)
    if not input then
        return ""
    end

    -- Preserve the existing two-layer URI decoding policy.
    local ok1, decoded1 = pcall(ngx.unescape_uri, input)

    if ok1 then
        input = decoded1
    end

    local ok2, decoded2 = pcall(ngx.unescape_uri, input)

    if ok2 then
        input = decoded2
    end

    -- Preserve separators at complete comment boundaries.
    input = input:gsub("/%*.-%*/", " ")
    input = input:gsub("<!%-%-.-%-%->", " ")

    -- Decode decimal and hexadecimal numeric entities once.
    input = input:gsub("&#([xX]?)([0-9a-fA-F]+);", decode_numeric_entity)

    -- Fold ASCII letters after decoding without modifying UTF-8 bytes.
    input = input:gsub("[A-Z]", function(char)
        return string.char(char:byte() + 32)
    end)

    -- Preserve the existing whitespace and NUL handling policy.
    input = input:gsub("%s+", " ")
    input = input:gsub("%z", "")

    return input
end

-- =============================================================================
-- INSPECTION FAILURE HANDLING
-- =============================================================================
local function reject_inspection(ctx, status, reason)
    ctx.security.waf_inspection_status = status
    ctx.security.waf_inspection_reason = reason

    ngx.log(
        status >= 500 and ngx.ERR or ngx.WARN,
        "[WAF][INSPECTION] status=", status,
        " reason=", reason
    )

    return ngx.exit(status)
end

local function checked_find(value, pattern, ctx)
    local first, _, err = re_find(value, pattern, "ijo")

    if err then
        return reject_inspection(
            ctx,
            503,
            "regex_engine_failure"
        )
    end

    return first
end

-- =============================================================================
-- CHECK
-- =============================================================================
local function check(value, ctx, source)

    if value == nil or value == "" then
        return false
    end

    if type(value) ~= "string" then
        return reject_inspection(
            ctx,
            400,
            "invalid_inspection_value"
        )
    end

    if #value > MAX_VALUE_SIZE then
        return reject_inspection(
            ctx,
            413,
            "value_size_exceeded"
        )
    end

    -- Enforce the shared request inspection budget before normalization.
    local budget = ctx.waf_inspection_budget
    local next_values = budget.values + 1
    local next_bytes = budget.bytes + #value

    if next_values > MAX_INSPECTED_VALUES then
        return reject_inspection(
            ctx,
            413,
            "inspection_values_exceeded"
        )
    end

    if next_bytes > MAX_INSPECTED_BYTES then
        return reject_inspection(
            ctx,
            413,
            "inspection_bytes_exceeded"
        )
    end

    budget.values = next_values
    budget.bytes = next_bytes

    local v = normalize(value)
    local is_attack = false

    -- ── SQLi ──────────────────────────────────────────────────
    if checked_find(v, SQLI_PATTERN, ctx) then
        -- ACTION CORE: Gắn cờ bị chặn lập tức khi có SQLi và đẩy điểm rủi ro
        -- thẳng lên 80 (chạm ngưỡng block của Risk Engine).
        ctx.security.waf_sqli = true
        ctx.security.block    = true   
        local base = 80
        -- Combination Bonus: Tăng max 100 điểm nếu nhận diện được là Bot/Scanner
        -- thực hiện cuộc tấn công này (phối hợp với module chống Bot).
        if ctx.security.bad_bot_scanner then base = math_min(base + 20, 100) end
        ctx.security.risk = math_min((ctx.security.risk or 0) + base, 100)
        table.insert(ctx.security.signals, "waf_sqli")

        ngx.log(ngx.WARN, "[WAF][SQLi] detected")
        
        is_attack = true
    end

    -- ── XSS ──────────────────────────────────────────────────
    if checked_find(v, XSS_PATTERN, ctx) then
        ctx.security.waf_xss = true
        ctx.security.block   = true   
        ctx.security.risk = math_min((ctx.security.risk or 0) + 80, 100)
        table.insert(ctx.security.signals, "waf_xss")

        ngx.log(ngx.WARN, "[WAF][XSS] detected")
        
        is_attack = true
    end

    return is_attack
end

-- =============================================================================
-- JSON NODE VALIDATION
-- =============================================================================

local function consume_json_nodes(value, remaining)
    if remaining <= 0 then
        return nil
    end

    remaining = remaining - 1

    if type(value) == "table" then
        for _, child in pairs(value) do
            remaining = consume_json_nodes(child, remaining)

            if remaining == nil then
                return nil
            end
        end
    end

    return remaining
end

-- =============================================================================
-- SCAN ARGS TABLE
-- =============================================================================
local function scan_args(args, ctx, depth)
    depth = depth or 1

    if depth > MAX_JSON_DEPTH then
        return reject_inspection(
            ctx,
            413,
            "argument_depth_exceeded"
        )
    end

    local found = false

    for key, value in pairs(args) do
        local value_type = type(value)

        if value_type == "table" then
            found = scan_args(value, ctx, depth + 1) or found
        elseif value_type == "string" or value_type == "number" then
            found = check(
                tostring(value),
                ctx,
                "data:" .. tostring(key)
            ) or found
        end
    end

    return found
end

-- =============================================================================
-- CREDENTIAL-AWARE FORM INSPECTION
-- =============================================================================
local function validate_credential_value(value, ctx)
    -- A form key without "=" may be represented as true by OpenResty.
    if value == true then
        return
    end

    if type(value) ~= "string" then
        return reject_inspection(
            ctx,
            400,
            "invalid_credential_value"
        )
    end

    if #value > MAX_VALUE_SIZE then
        return reject_inspection(
            ctx,
            413,
            "credential_size_exceeded"
        )
    end
end

local function inspect_form_field(name, value, ctx, credential_fields)
    if not credential_fields or not credential_fields[name] then
        return scan_args({ [name] = value }, ctx)
    end

    -- Credentials remain subject to parser and size limits,
    -- but are not passed to normalization or regex matching.
    if type(value) == "table" then
        for _, item in ipairs(value) do
            validate_credential_value(item, ctx)
        end
    else
        validate_credential_value(value, ctx)
    end
end

-- =============================================================================
-- HEADER INSPECTION
-- =============================================================================
local function scan_header(value, ctx, source)
    if value == nil then
        return false
    end

    if type(value) == "string" then
        return check(value, ctx, source)
    end

    if type(value) ~= "table" then
        return reject_inspection(
            ctx,
            400,
            "invalid_header_value"
        )
    end

    local found = false

    for _, item in ipairs(value) do
        if type(item) ~= "string" then
            return reject_inspection(
                ctx,
                400,
                "invalid_repeated_header_value"
            )
        end

        found = check(item, ctx, source) or found
    end

    return found
end

-- =============================================================================
-- BODY FILE READER
-- =============================================================================
local function read_body_file(path, ctx)
    local file = io.open(path, "rb")

    if not file then
        return reject_inspection(
            ctx,
            503,
            "body_file_open_failure"
        )
    end

    local read_ok, body, read_error = pcall(
        file.read,
        file,
        MAX_BODY_SIZE + 1
    )

    local close_ok, closed = pcall(
        file.close,
        file
    )

    if not read_ok or read_error or not close_ok or not closed then
        return reject_inspection(
            ctx,
            503,
            "body_file_io_failure"
        )
    end

    return body or ""
end


-- =============================================================================
-- MAIN
-- =============================================================================
function _M.run(ctx)
    ctx.security = ctx.security or {}
    ctx.security.signals = ctx.security.signals or {}

    -- Initialize a fresh inspection budget for each request.
    ctx.waf_inspection_budget = {
        values = 0,
        bytes = 0,
    }

    local found = false

    -- 1. URI PATH AND QUERY ARGUMENTS

    found = check(ngx.var.uri, ctx, "uri") or found

    local args, args_error = ngx.req.get_uri_args(MAX_ARGUMENTS)

    if args_error == "truncated" then
        return reject_inspection(ctx, 413, "query_arguments_truncated")
    end

    if args_error or type(args) ~= "table" then
        return reject_inspection(ctx, 400, "query_parser_failure")
    end

    found = scan_args(args, ctx) or found

    -- 2. REQUEST HEADERS

    local headers, headers_error = ngx.req.get_headers(MAX_HEADERS)

    if headers_error == "truncated" then
        return reject_inspection(ctx, 431, "headers_truncated")
    end

    if headers_error or type(headers) ~= "table" then
        return reject_inspection(ctx, 400, "header_parser_failure")
    end

    local inspected_headers = {
        "user-agent",
        "referer",
        "x-forwarded-for",
        "cookie",
        "authorization",
    }

    for _, name in ipairs(inspected_headers) do
        found = scan_header(
            headers[name],
            ctx,
            "header:" .. name
        ) or found
    end

    -- 3. REQUEST BODY POLICY

    local method = ngx.req.get_method()

    if method ~= "POST" and method ~= "PUT" and method ~= "PATCH" then
        return
    end

    local content_type = headers["content-type"] or ""

    if type(content_type) ~= "string" then
        return reject_inspection(ctx, 400, "invalid_content_type")
    end

    local media_type = content_type:match("^([^;]+)") or ""
    media_type = media_type:match("^%s*(.-)%s*$"):lower()

    local credential_fields

    if method == "POST" then
        credential_fields = CREDENTIAL_FIELDS[ngx.var.uri]
    end

    -- 4. BOUNDED BODY READING

    ngx.req.read_body()

    local body = ngx.req.get_body_data()
    local from_file = false

    if body == nil then
        local path = ngx.req.get_body_file()

        if path then
            from_file = true
            body = read_body_file(path, ctx)
        end
    end

    if body == nil then
        local content_length = tonumber(headers["content-length"])

        if content_length and content_length > 0 then
            return reject_inspection(ctx, 503, "body_unavailable")
        end

        if media_type == "multipart/form-data" then
            return reject_inspection(
                ctx,
                400,
                "multipart_body_missing"
            )
        end

        return
    end

    if #body > MAX_BODY_SIZE then
        return reject_inspection(ctx, 413, "body_size_exceeded")
    end

    -- 5. CONTENT-TYPE-AWARE PARSING

    if credential_fields and #body > 0
        and media_type ~= "application/x-www-form-urlencoded"
        and media_type ~= "multipart/form-data"
    then
        return reject_inspection(
            ctx,
            415,
            "unsupported_credential_content_type"
        )
    end

    if media_type == "multipart/form-data" then
        local fields, status, reason = multipart.parse(
            body,
            content_type,
            MULTIPART_LIMITS
        )

        if not fields then
            return reject_inspection(ctx, status, reason)
        end

        for _, field in ipairs(fields) do
            inspect_form_field(
                field.name,
                field.value,
                ctx,
                credential_fields
            )
        end

    elseif media_type == "application/json" then
        local data, decode_error = json_decoder.decode(body)

        if decode_error or data == nil then
            if type(decode_error) == "string"
                and decode_error:find(
                    "Found too many nested data structures",
                    1,
                    true
                )
            then
                return reject_inspection(
                    ctx,
                    413,
                    "json_depth_exceeded"
                )
            end

            return reject_inspection(
                ctx,
                400,
                "json_parser_failure"
            )
        end

        if consume_json_nodes(data, MAX_JSON_NODES) == nil then
            return reject_inspection(
                ctx,
                413,
                "json_nodes_exceeded"
            )
        end

        local data_type = type(data)

        if data_type == "table" then
            scan_args(data, ctx)
        elseif data_type == "string" or data_type == "number" then
            check(tostring(data), ctx, "body:json_scalar")
        end

    elseif media_type == "application/x-www-form-urlencoded" then
        local post_args
        local post_error

        if from_file then
            post_args, post_error = ngx.decode_args(
                body,
                MAX_ARGUMENTS
            )
        else
            post_args, post_error = ngx.req.get_post_args(
                MAX_ARGUMENTS
            )
        end

        if post_error == "truncated" then
            return reject_inspection(
                ctx,
                413,
                "form_arguments_truncated"
            )
        end

        if post_error or type(post_args) ~= "table" then
            return reject_inspection(
                ctx,
                400,
                "form_parser_failure"
            )
        end

        for name, value in pairs(post_args) do
            inspect_form_field(
                name,
                value,
                ctx,
                credential_fields
            )
        end

    else
        check(body, ctx, "body:raw")
    end

end

return _M
