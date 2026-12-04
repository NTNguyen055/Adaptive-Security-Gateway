-- =============================================================================
-- WAF MULTIPART PARSER CONTRACT
-- =============================================================================
-- Pure Lua tests. Run with resty -I /asg/lua or Lua with LUA_PATH configured.
-- No HTTP, credentials, regex engine, file writes or external dependencies.
local parser = require "waf_multipart"
local boundary = "AsgCase123"
local marker = "--" .. boundary
local content_type = "multipart/form-data; boundary=" .. boundary
local limits = { body = 1024 * 1024, parts = 100, value = 8192 }
local CRLF = "\r\n"

local function part(headers, value)
    return marker .. CRLF .. headers .. CRLF .. CRLF .. value .. CRLF
end

local function field(name, value)
    return part('Content-Disposition: form-data; name="' .. name .. '"', value)
end

local function file(name, filename, value)
    local disposition = 'Content-Disposition: form-data; name="' .. name .. '"'
        .. '; filename="' .. filename .. '"'
    return part(disposition .. CRLF .. "Content-Type: application/octet-stream", value)
end

local function complete(parts)
    return table.concat(parts) .. marker .. "--" .. CRLF
end

local sample = field("note", "sample text")
local mixed = complete({ sample, file("profile_pic", "sample.bin", "\0\255binary") })
local disposition = 'Content-Disposition: form-data; name="note"'
local cases = {
    { id = "MP-001", body = mixed, values = { "sample text" } },
    { id = "MP-002", body = complete({ field("note", "one"), field("note", "two") }),
        values = { "one", "two" } },
    { id = "MP-003", body = mixed, content_type = 'Multipart/Form-Data; boundary="' .. boundary .. '"',
        values = { "sample text" } },
    { id = "MP-004", body = complete({ sample }), content_type = "multipart/form-data", status = 400 },
    { id = "MP-005", body = sample, status = 400 },
    { id = "MP-006", body = complete({ part(disposition .. '; name="other"', "sample") }), status = 400 },
    { id = "MP-007", body = complete({ part(disposition .. CRLF .. disposition, "sample") }), status = 400 },
    { id = "MP-008", body = complete({ part(disposition .. CRLF .. "Content-Transfer-Encoding: base64",
        "c2FtcGxl") }), status = 400 },
    { id = "MP-009", body = complete({ part(disposition .. "; filename*=utf-8''sample.bin", "sample") }),
        status = 400 },
    { id = "MP-010", body = complete({ file("pic", "", "") }), values = { "" } },
    { id = "MP-011", body = complete({ file("pic", "", "sample") }), status = 400 },
    { id = "MP-012", body = complete({ file("pic", "../sample.bin", "sample") }), status = 400 },
    { id = "MP-013", body = complete({ field("note", "sample" .. marker .. "sample") }), status = 400 },
    { id = "MP-014", body = complete({ field("note", string.rep("a", limits.value + 1)) }), status = 413 },
    { id = "MP-015", body = complete({ field("note", string.rep("a", limits.value)) }),
        values = { string.rep("a", limits.value) } },
    { id = "MP-016", body = complete({ part(disposition .. CRLF .. "Content-Type: "
        .. string.rep("a", 1024), "sample") }), status = 413 },
    { id = "MP-017", body = complete({ sample }) .. "extra", status = 400 },
    { id = "MP-018", body = complete({ sample }), content_type = content_type .. "; boundary=Other",
        status = 400 },
}

local many = {}

for index = 1, limits.parts do
    many[index] = field("note", "")
end

local empty_values = {}

for index = 1, limits.parts do
    empty_values[index] = ""
end

cases[#cases + 1] = { id = "MP-019", body = complete(many), values = empty_values }
many[#many + 1] = field("note", "")
cases[#cases + 1] = { id = "MP-020", body = complete(many), status = 413 }
cases[#cases + 1] = { id = "MP-021", body = complete({ file("pic", "sample.bin",
    string.rep("a", limits.body)) }), status = 413 }

local passed = 0

for _, case in ipairs(cases) do
    local fields, status, reason = parser.parse(case.body, case.content_type or content_type, limits)
    local ok

    if case.status then
        ok = fields == nil and status == case.status and type(reason) == "string"
    else
        ok = type(fields) == "table" and #fields == #case.values and status == nil

        if ok then
            for index, expected in ipairs(case.values) do
                if fields[index].value ~= expected then
                    ok = false
                    break
                end
            end
        end
    end

    if ok then
        passed = passed + 1
    end

    print(case.id .. " " .. (ok and "PASS" or "FAIL"))
end

print(string.format("MULTIPART_PARSER total=%d passed=%d failed=%d", #cases, passed, #cases - passed))
os.exit(passed == #cases and 0 or 1)
