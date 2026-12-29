"""Assertions for the lab identity boundary. No network or actual credentials."""
import subprocess
import tempfile
from pathlib import Path

from run_p64f import candidate, lab, sessions

CHECK = """package.path="/lua/?.lua;"..package.path
local group=require("p64f_group").group
ngx={var={},md5=function(v) return v end}
local function original(ctx,ip) return ctx.security.jwt_valid and "jwt" or ip end
local function check(cookie,principal,expected,security)
    ngx.var.http_cookie=cookie
    local ctx={security=security or {jwt_public_path=true}}
    local function lookup(s)
        if principal=="error" then error("missing") end
        assert(s==string.rep("a",32))
        return principal
    end
    assert(group(ctx,"ip",original,lookup)==expected,expected)
end
local c="sessionid="..string.rep("a",32)
check(c,"verified:42","verified:ip:42")
check(c,"guest:42","guest:ip:42")
check(c,"verified:42","jwt",{jwt_valid=true})
check(c,"verified:42","ip",{})
check(nil,"verified:42","ip")
check(c,nil,"ip")
check(c,"error","ip")
check(c,"verified:0","ip")
check(c.."; "..c,"verified:42","ip")
check("sessionid=invalid","verified:42","ip")
print("PASS public scope, JWT precedence, missing, invalid, duplicate, lookup error, guest namespace")
"""


if __name__=="__main__":
    pair,table = sessions()
    assert len(table)==6 and len(set(table.values()))==4
    print("PASS synthetic Django accounts, guest sessions, shared account, revoked before snapshot")
    with tempfile.TemporaryDirectory(dir=lab.REPO) as tmp:
        path = candidate(Path(tmp),"session_groups",table=table)
        (path/"check.lua").write_text(CHECK)
        subprocess.run(["docker","run","--rm","--network","none","--pull","never",
                        "-v",f"{path}:/lua:ro","--entrypoint",
                        "/usr/local/openresty/luajit/bin/luajit","adaptive-security-gateway:local",
                        "/lua/check.lua"],check=True)
