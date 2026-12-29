"""Local only. Snapshot synthetic Django sessions for an isolated gateway mount."""
from hashlib import sha256
import json
from pathlib import Path
import secrets
import shutil
import tempfile

from run_p64e import build, inject, lab, live, measure

HERE = Path(__file__).resolve().parent


def sessions():
    import django
    from django.conf import settings
    settings.configure(SECRET_KEY=secrets.token_hex(32),USE_TZ=True,
        DATABASES={"default":{"ENGINE":"django.db.backends.sqlite3","NAME":":memory:"}},
        INSTALLED_APPS=["django.contrib.auth","django.contrib.contenttypes","django.contrib.sessions"],
        SESSION_ENGINE="django.contrib.sessions.backends.cache",
        CACHES={"default":{"BACKEND":"django.core.cache.backends.locmem.LocMemCache"}})
    django.setup()
    from django.contrib.auth import get_user, get_user_model, login
    from django.contrib.sessions.backends.cache import SessionStore
    from django.core.management import call_command
    from django.test import RequestFactory
    call_command("migrate",verbosity=0)
    factory = RequestFactory()

    def issue(uid):
        req = factory.get("/")
        req.session = SessionStore()
        if uid:
            user,_ = get_user_model().objects.get_or_create(pk=uid,defaults={"username":f"lab{uid}"})
            login(req,user)
        else:
            req.session["lab_guest"] = True
        req.session.save()
        return req.session.session_key

    def resolve(sid):
        req = factory.get("/")
        req.session = SessionStore(session_key=sid)
        if not req.session.exists(sid):
            return None
        user = get_user(req)
        if user.is_authenticated:
            return "verified:"+str(user.pk)
        return "guest" if req.session.get("lab_guest") else None

    revoked = issue(3)
    SessionStore(session_key=revoked).flush()
    assert resolve(revoked) is None
    pair = {name:dict(dense=issue(uid),slow=issue(other))
            for name,uid,other in [("session",1,2),("guest",None,None),("same",1,1)]}
    table = {}
    for name,actors in pair.items():
        for i,(actor,sid) in enumerate(actors.items(),1):
            result = resolve(sid)
            expected = "guest" if name=="guest" else "verified:"+str(1 if name=="same" else i)
            assert result == expected
            table[sha256(sid.encode()).hexdigest()] = result+":"+str(i) if result=="guest" else result
    return pair,table


def candidate(root,v,trace=False,table=None):
    if v=="combined":
        from run_p64e1 import candidate as rate_candidate
        path = rate_candidate(root/v,"confirm_rate",trace)
        inject(path/"ml_adaptive_hook.lua","and ctx.security.jwt_valid == true",
               "and (ctx.security.jwt_valid == true or ctx.security.lab_session_account)")
    else:
        path = build(root/v,"gap",trace)
    if v=="gap":
        return path
    shutil.copyfile(HERE/"p64f_group.lua",path/"p64f_group.lua")
    if v=="combined":
        inject(path/"p64f_group.lua",'            return ngx.md5("verified:"',
               '            ctx.security.lab_session_account = true\n            return ngx.md5("verified:"')
    entries = "".join(f'["{key}"]="{value}",' for key,value in (table or {}).items())
    inject(path/"p64c_policy.lua","return M", """local original = M.group
local records = {""" + entries + """}
local function lookup(sid)
    local digest = require("resty.sha256"):new()
    digest:update(sid)
    return records[require("resty.string").to_hex(digest:final())]
end
function M.group(ctx,remote)
    return require("p64f_group").group(ctx,remote,original,lookup)
end
return M""")
    return path


if __name__=="__main__":
    pair,table = sessions()

    def runner(v,scenario,seed,secret):
        return measure(v,scenario,seed,secret,sessions=pair[scenario])

    with tempfile.TemporaryDirectory(dir=lab.REPO) as tmp, open("nat.jsonl","x") as out:
        live(Path(tmp),out,("gap","session_groups"),
             builder=lambda r,v,t:candidate(r,v,t,table),runner=runner,
             scenarios=("session","guest","same"),seeds=(99400,99401))
