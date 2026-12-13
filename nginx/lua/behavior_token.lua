-- Lab-only HMAC-SHA256 equality tokens; no configuration or request can enable capture.
-- Key and generation must be provisioned by a trusted caller; never log either input.

local M = {}
local LIMITS = { group = 64, path = 4096, ua = 1024 }

local function opaque(value)
    return type(value) == "string" and #value == 32 and value:match("^[0-9a-f]+$") ~= nil
end

function M.new(key, generation)
    assert(type(key) == "string" and #key == 32 and opaque(generation), "invalid token scope")

    -- Reuse the EVP_MD declaration from the vendored OpenSSL binding.
    -- Resolve symbols at setup; no fallback to unkeyed hashing.
    local ffi = require "ffi"
    require "resty.evp"
    ffi.cdef[[
        unsigned char *HMAC(const EVP_MD *evp_md, const void *key, int key_len,
            const unsigned char *d, size_t n, unsigned char *md, unsigned int *md_len);
    ]]
    local digest = ffi.C.EVP_get_digestbyname("SHA256")
    local mac = ffi.C.HMAC
    assert(digest ~= nil, "token backend unavailable")
    local prefix = "asg-behavior-v1\0" .. generation .. "\0"

    return function(domain, value)
        local limit = type(domain) == "string" and LIMITS[domain]
        assert(limit and type(value) == "string" and #value > 0 and #value <= limit,
            "invalid token input")
        local message = prefix .. domain .. "\0" .. value
        local output = ffi.new("unsigned char[32]")
        local size = ffi.new("unsigned int[1]")
        local result = mac(digest, key, #key, message, #message, output, size)
        assert(result ~= nil and size[0] == 32, "token backend failure")
        local raw = ffi.string(output, 16)
        return (raw:gsub(".", function(byte)
            return string.format("%02x", string.byte(byte))
        end))
    end
end

return M
