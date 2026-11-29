-- =============================================================================
-- WAF NORMALIZATION CONTRACT
-- =============================================================================
-- Run with OpenResty resty CLI; synthetic text only, no network or request traffic.
-- Access the existing private normalizer without changing production source.
-- The contract concerns inspection copies, not upstream request contents.

local source = arg[1] or "nginx/lua/waf_sqli_xss.lua"


-- =============================================================================
-- 1. RUNTIME AND MODULE SETUP
-- =============================================================================

local function fatal(reason)
    io.stderr:write("HARNESS_ERROR " .. reason .. "\n")
    os.exit(2)
end

local function get_upvalue(fn, target)
    local index = 1

    while true do
        local name, value = debug.getupvalue(fn, index)

        if not name then
            return nil
        end

        if name == target then
            return value
        end

        index = index + 1
    end
end

if not ngx or not ngx.re or type(ngx.unescape_uri) ~= "function" then
    fatal("resty_required")
end

if ngx.unescape_uri("%41") ~= "A" then
    fatal("uri_decoder_selfcheck")
end

local chunk = loadfile(source)

if not chunk then
    fatal("source_load")
end

local loaded, waf = pcall(chunk)

if not loaded or type(waf) ~= "table" or type(waf.run) ~= "function" then
    fatal("module_load")
end

local check = get_upvalue(waf.run, "check")

if type(check) ~= "function" then
    fatal("check_upvalue_missing")
end

local normalize = get_upvalue(check, "normalize")

if type(normalize) ~= "function" then
    fatal("normalize_upvalue_missing")
end


-- =============================================================================
-- 2. SYNTHETIC CONTRACT CASES
-- =============================================================================
-- Preserve valid Unicode scalars as UTF-8. Preserve invalid entity spelling
-- rather than silently deleting it. Fold ASCII letters consistently for
-- inspection. Maintain a separator at removed complete comment boundaries.
-- These are design expectations, not claims about every HTTP parsing context.

local cases = {
    {
        id = "NORM-001",
        category = "nil_input",
        expected = "",
    },
    {
        id = "NORM-002",
        category = "empty_input",
        input = "",
        expected = "",
    },
    {
        id = "NORM-003",
        category = "ascii_case",
        input = "ABC Sample",
        expected = "abc sample",
    },
    {
        id = "NORM-004",
        category = "whitespace",
        input = "alpha\t\n  beta",
        expected = "alpha beta",
    },
    {
        id = "NORM-005",
        category = "literal_utf8",
        input = "tên giả lập: nguyễn",
        expected = "tên giả lập: nguyễn",
    },
    {
        id = "NORM-006",
        category = "uri_decode",
        input = "Sample%20Text",
        expected = "sample text",
    },
    {
        id = "NORM-007",
        category = "two_uri_layers",
        input = "Sample%2520Text",
        expected = "sample text",
    },
    {
        id = "NORM-008",
        category = "decimal_ascii",
        input = "sample &#97;",
        expected = "sample a",
    },
    {
        id = "NORM-009",
        category = "hex_ascii_case",
        input = "sample &#x41;",
        expected = "sample a",
    },
    {
        id = "NORM-010",
        category = "latin_utf8",
        input = "caf&#233;",
        expected = "café",
    },
    {
        id = "NORM-011",
        category = "vietnamese_decimal",
        input = "nguy&#7877;n",
        expected = "nguyễn",
    },
    {
        id = "NORM-012",
        category = "vietnamese_hex",
        input = "nguy&#x1ec5;n",
        expected = "nguyễn",
    },
    {
        id = "NORM-013",
        category = "supplementary_scalar",
        input = "icon &#128512;",
        expected = "icon 😀",
    },
    {
        id = "NORM-014",
        category = "invalid_surrogate",
        input = "sample &#55296; text",
        expected = "sample &#55296; text",
    },
    {
        id = "NORM-015",
        category = "out_of_range_scalar",
        input = "sample &#1114112; text",
        expected = "sample &#1114112; text",
    },
    {
        id = "NORM-016",
        category = "malformed_entity",
        input = "sample &#oops; text",
        expected = "sample &#oops; text",
    },
    {
        id = "NORM-017",
        category = "sql_comment_boundary",
        input = "alpha/* note */beta",
        expected = "alpha beta",
    },
    {
        id = "NORM-018",
        category = "html_comment_boundary",
        input = "alpha<!-- note -->beta",
        expected = "alpha beta",
    },
}


-- =============================================================================
-- 3. CONTRACT EXECUTION
-- =============================================================================
-- Do not print input, normalized output, or exception text. Errors are distinct
-- from comparison failures. No WAF detection or HTTP decision is inferred.

local passed = 0
local failed = 0
local errors = 0

print("ASG WAF normalization contract | asg-p0.6-normalization-v1")
print("ID CATEGORY RESULT")

for _, case in ipairs(cases) do
    local ran, actual = pcall(normalize, case.input)
    local result

    if not ran or type(actual) ~= "string" then
        errors = errors + 1
        result = "ERROR"
    elseif actual ~= case.expected then
        failed = failed + 1
        result = "FAIL_CONTRACT"
    else
        passed = passed + 1
        result = "PASS"
    end

    print(table.concat({ case.id, case.category, result }, " "))
end


-- =============================================================================
-- 4. SUMMARY AND EXIT CONTRACT
-- =============================================================================

print(string.format(
    "NORMALIZATION total=%d passed=%d failed=%d errors=%d",
    #cases,
    passed,
    failed,
    errors
))

if errors > 0 or failed > 0 then
    os.exit(1)
end
