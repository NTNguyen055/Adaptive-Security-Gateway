"""LOCAL-only helper for real Django/WAF multipart compatibility verification."""
import base64
import io
import os
import re
import secrets
import sys
from importlib import import_module

import django


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


django.setup()

from django.conf import settings
from django.contrib.auth import (
    BACKEND_SESSION_KEY,
    HASH_SESSION_KEY,
    SESSION_KEY,
    get_user,
    get_user_model,
)
from django.test import RequestFactory
from django.core.files.storage import FileSystemStorage
from django.core.files.uploadhandler import MemoryFileUploadHandler, TemporaryFileUploadHandler
from django.db import transaction
from django.http.multipartparser import MultiPartParser


# A tiny synthetic PNG, independent of any real uploaded file.
PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGNwrNgC"
    "AAJrAW4EGIGOAAAAAElFTkSuQmCC"
)
BOUNDARY = "ASGCaseBoundary123"
FIRST_NAME = "Nguyễn"
LAST_NAME = "ASG Multipart"


def local_guard():
    check(os.environ.get("APP_ENV") == "local", "Not LOCAL")
    check(settings.SETTINGS_MODULE == "docappsystem.settings_local", "Unexpected settings")
    check(settings.DEBUG is False, "DEBUG must be off")
    check(settings.LOGIN_ACCOUNTING_ENABLED is False, "V3 must be off")
    check(settings.DATABASES["default"]["HOST"] == "db", "Unexpected database host")
    check(settings.USE_X_FORWARDED_HOST is False, "Forwarded host trust enabled")
    check(settings.USE_X_FORWARDED_PORT is False, "Forwarded port trust enabled")
    check(settings.CSRF_TRUSTED_ORIGINS == [], "Unexpected trusted origins")
    check(settings.SESSION_ENGINE == "django.contrib.sessions.backends.cache", "Session backend")
    check(settings.SESSION_COOKIE_NAME == "sessionid", "Session cookie name")
    check(settings.CSRF_COOKIE_NAME == "csrftoken", "CSRF cookie name")
    check(not settings.CSRF_USE_SESSIONS, "Unexpected CSRF session mode")
    check("django.contrib.auth.backends.ModelBackend" in settings.AUTHENTICATION_BACKENDS,
          "ModelBackend unavailable")
    check(isinstance(get_user_model()._meta.get_field("profile_pic").storage, FileSystemStorage),
          "Refusing non-local upload storage")


def make_body(parts):
    result = bytearray()
    for headers, value in parts:
        result.extend(f"--{BOUNDARY}\r\n".encode())
        result.extend(headers.encode() + b"\r\n\r\n" + value + b"\r\n")
    result.extend(f"--{BOUNDARY}--\r\n".encode())
    return bytes(result)


def part(name, value, filename=None, extra=""):
    header = f'Content-Disposition: form-data; name="{name}"'
    if filename is not None:
        header += f'; filename="{filename}"'
    if extra:
        header += "\r\n" + extra
    return header, value


def parse_django(body, content_type):
    handlers = [MemoryFileUploadHandler(), TemporaryFileUploadHandler()]
    post, files = MultiPartParser(
        {"CONTENT_TYPE": content_type, "CONTENT_LENGTH": str(len(body))},
        io.BytesIO(body), handlers, encoding="utf-8",
    ).parse()
    try:
        text = {name: list(values) for name, values in post.lists()}
        uploads = {
            name: [(item.name, item.read()) for item in values]
            for name, values in files.lists()
        }
        return text, uploads
    finally:
        for _, values in files.lists():
            for item in values:
                item.close()


def lua_string(value):
    if isinstance(value, str):
        value = value.encode("utf-8")
    # Byte escapes preserve UTF-8 and binary data exactly, without code injection.
    return '"' + "".join(f"\\{byte:03d}" for byte in value) + '"'


def emit_differential():
    content_type = f"multipart/form-data; boundary={BOUNDARY}"
    photo = part("profile_pic", PNG, "fixture.png", "Content-Type: image/png")
    name = part("first_name", FIRST_NAME.encode())
    repeat = part("first_name", b"Second")
    ordinary = make_body([name, photo])
    # Positive cases require exact Django POST/FILES expectations before comparing Lua.
    positives = [
        ("DIFF-01", ordinary, {"first_name": [FIRST_NAME]},
         {"profile_pic": [("fixture.png", PNG)]}),
        ("DIFF-02", make_body([name, repeat, photo]),
         {"first_name": [FIRST_NAME, "Second"]}, {"profile_pic": [("fixture.png", PNG)]}),
        ("DIFF-03", make_body([part("first_name", b""), photo]),
         {"first_name": [""]}, {"profile_pic": [("fixture.png", PNG)]}),
        ("DIFF-04", make_body([part("first_name", b"Plain", extra="Content-Type: text/plain")]),
         {"first_name": ["Plain"]}, {}),
        ("DIFF-05", make_body([part("profile_pic", b"", "")]),
         {"profile_pic": [""]}, {}),
        ("DIFF-06", make_body([part("first_name", b"opaque", "fixture.txt"), repeat]),
         {"first_name": ["Second"]}, {"first_name": [("fixture.txt", b"opaque")]}),
        ("DIFF-07", make_body([part("first_name", b"alert(1)"),
                               part("profile_pic", b"\x00alert(1)\xff", "fixture.bin")]),
         {"first_name": ["alert(1)"]}, {"profile_pic": [("fixture.bin", b"\x00alert(1)\xff")]}),
    ]
    # Strict Gateway rejection is required even when Django is more permissive.
    rejected = [
        ("DIFF-08", ordinary, "multipart/form-data", 400),
        ("DIFF-09", ordinary + b"epilogue", content_type, 400),
        ("DIFF-10", make_body([part("first_name", b"YQ==", extra="Content-Transfer-Encoding: base64")]),
         content_type, 400),
        ("DIFF-11", make_body([part("profile_pic", PNG, "ảnh.png")]), content_type, 400),
        ("DIFF-12", make_body([part("first_name", b"a" * 8193)]), content_type, 413),
        ("DIFF-13", make_body([part("first_name", b"x--" + BOUNDARY.encode() + b"y")]),
         content_type, 400),
        ("DIFF-14", make_body([part("profile_pic", b"not-empty", "")]), content_type, 400),
    ]
    print('local parser = require "waf_multipart"')
    print("local cases = {}")
    for ident, body, expected_text, expected_files in positives:
        text, files = parse_django(body, content_type)
        check(text == expected_text and files == expected_files, f"{ident}: Django contract mismatch")
        print(f"DJANGO {ident}: text/file contract verified", file=sys.stderr)
        print("cases[#cases + 1] = { id = " + lua_string(ident) + ",")
        print("body = " + lua_string(body) + ", content_type = " + lua_string(content_type) + ",")
        print("expected = {")
        for key, values in text.items():
            print("[" + lua_string(key) + "] = {" + ",".join(map(lua_string, values)) + "},")
        print("} }")
    for ident, body, kind, status in rejected:
        try:
            text, files = parse_django(body, kind)
            outcome = f"parsed text_keys={len(text)} file_keys={len(files)}"
        except Exception as exc:  # Backend differential is diagnostic for rejected cases.
            outcome = type(exc).__name__
        print(f"DJANGO {ident}: {outcome}; Gateway strict rejection required", file=sys.stderr)
        print("cases[#cases + 1] = { id = " + lua_string(ident) + ",")
        print("body = " + lua_string(body) + ", content_type = " + lua_string(kind) + ",")
        print(f"status = {status} }}")
    print(r'''
local limits = { body = 1048576, parts = 100, value = 8192 }
local passed = 0
for _, case in ipairs(cases) do
    local fields, status = parser.parse(case.body, case.content_type, limits)
    if case.status then
        assert(fields == nil and status == case.status, case.id .. ": rejection mismatch")
    else
        assert(type(fields) == "table", case.id .. ": rejected compatible body")
        local seen = {}
        for _, field in ipairs(fields) do
            local values = case.expected[field.name]
            local index = (seen[field.name] or 0) + 1
            assert(values and values[index] == field.value, case.id .. ": text mismatch")
            seen[field.name] = index
        end
        for name, values in pairs(case.expected) do
            assert(seen[name] == #values, case.id .. ": missing text value")
        end
    end
    passed = passed + 1
    print("PASS " .. case.id)
end
print(string.format("Multipart differential: %d/%d PASS", passed, #cases))
''')


def fixture_names(run):
    check(re.fullmatch(r"[0-9]+-[0-9]+-[0-9]+", run), "Invalid fixture identifier")
    return "asg_mp_" + run.replace("-", "_"), f"asg-mp-{run}@example.invalid", f"asg-mp-{run}.png"


def session_store(key):
    check(re.fullmatch(r"[0-9a-f]{32}", key), "Invalid fixture session key")
    return import_module(settings.SESSION_ENGINE).SessionStore(session_key=key)


def fixture(action, run, key):
    name, email, filename = fixture_names(run)
    User = get_user_model()

    field = User._meta.get_field("profile_pic")
    store = session_store(key)

    query = User.objects.filter(username=name, email=email, user_type="1")
    expected_path = field.generate_filename(User(username=name), filename)
    storage = field.storage

    if action == "preflight":
        check(not User.objects.filter(username=name).exists(), "Fixture username exists")
        check(not User.objects.filter(email=email).exists(), "Fixture email exists")
        check(not store.exists(key), "Fixture session exists")
        check(not storage.exists(expected_path), "Fixture upload already exists")

    elif action == "create":
        # A deliberately unusable password; do not retest login accounting.
        with transaction.atomic():
            check(
                not User.objects.filter(username=name).exists(),
                "Fixture username exists",
            )
            check(
                not User.objects.filter(email=email).exists(),
                "Fixture email exists",
            )

            user = User.objects.create_user(
                username=name,
                email=email,
                user_type="1",
                password=None,
            )

        # Initialize session data without loading a nonexistent cache entry.
        store.clear()

        check(
            store.session_key == key,
            "Session key changed before initialization",
        )

        store[SESSION_KEY] = str(user.pk)
        store[BACKEND_SESSION_KEY] = "django.contrib.auth.backends.ModelBackend"
        store[HASH_SESSION_KEY] = user.get_session_auth_hash()
        store.set_expiry(600)

        check(
            store.session_key == key,
            "Session key changed before persistence",
        )

        store.save(must_create=True)

        check(
            store.session_key == key,
            "Session key changed during persistence",
        )

        # Verify authentication through a fresh Django session instance.
        persisted_store = session_store(key)

        check(
            persisted_store.exists(key),
            "Expected session was not persisted",
        )

        request = RequestFactory().get("/profile/", secure=True)
        request.session = persisted_store
        authenticated_user = get_user(request)

        check(
            authenticated_user.is_authenticated,
            "Persisted session does not authenticate",
        )

        check(
            authenticated_user.pk == user.pk,
            "Persisted session identity mismatch",
        )

        print("PASS Disposable session fixture created")
        print("PASS Persisted Django session and authentication verified")

    elif action == "verify":
        user = query.get()
        check(user.first_name == FIRST_NAME and user.last_name == LAST_NAME, "Text not persisted")
        check(user.profile_pic.name == expected_path, "Unexpected stored filename")

        with storage.open(expected_path, "rb") as uploaded:
            check(uploaded.read(len(PNG) + 1) == PNG, "Stored file bytes mismatch")
        print("PASS Multipart text fields and uploaded bytes persisted exactly")

    elif action == "cleanup":
        with transaction.atomic():
            user = query.select_for_update().first()
            data = store.load()
            if data:
                check(user is not None and data.get(SESSION_KEY) == str(user.pk),
                      "Session ownership mismatch")
                store.delete(key)
            if user is not None:
                check(not user.has_usable_password(), "Fixture password unexpectedly usable")
                check(user.profile_pic.name in ("", expected_path), "Unexpected fixture file path")
                user.delete()
            if storage.exists(expected_path):
                storage.delete(expected_path)
            check(not query.exists() and not store.exists(key) and not storage.exists(expected_path),
                  "Fixture cleanup incomplete")
        print("PASS Exact synthetic account, session and upload removed")
    else:
        raise RuntimeError("Unknown fixture action")

def main():
    local_guard()
    action = sys.argv[1]

    if action == "guard":
        print("PASS LOCAL Django runtime and storage verified")

    elif action == "differential":
        emit_differential()

    elif action == "tokens":
        print(secrets.token_hex(16), secrets.token_hex(16))

    elif action == "png":
        sys.stdout.buffer.write(PNG)

    else:
        fixture(action, *sys.argv[2:])

if __name__ == "__main__":
    main()
