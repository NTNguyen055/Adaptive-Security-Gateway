"""Django-side E1 fixture projection and transactional bootstrap.

Executed inside the verified benchmark app image by runtime_inspector.py.
No deletion, migration, update of existing rows, or external requests.
"""

import socket

from fixture_contract import COUNTS, FIXTURE_ID, SEED, expected_fixture, validate_fixture
from safety_guards import require


def seed_or_validate(read_fixture, insert_fixture, *, allow_seed: bool) -> dict:
    """Caller must hold the maintenance lock and database transaction."""
    actual = read_fixture()
    empty = all(actual[model] == [] for model in COUNTS)
    if empty and allow_seed is True:
        insert_fixture(expected_fixture())
        return {"operation": "seeded", **validate_fixture(read_fixture())}
    return {"operation": "validated", **validate_fixture(actual)}


def project_fixture(models: dict) -> dict:
    """Project actual rows and relations, not expected data or counts alone."""
    for name, count in COUNTS.items():
        require(models[name].objects.count() <= count, "unexpected_fixture_rows")
    doc = {"fixture_id": FIXTURE_ID, "seed": SEED, **{name: [] for name in COUNTS}}
    doc["Specialization"] = list(models["Specialization"].objects.values("sname"))
    doc["Page"] = list(models["Page"].objects.values(
        "pagetitle", "address", "aboutus", "email", "mobilenumber"))
    for user in models["CustomUser"].objects.all():
        doc["CustomUser"].append({
            "username": user.username,
            "email": user.email,
            "first_name": user.first_name,
            "last_name": user.last_name,
            "user_type": user.user_type,
            "profile_pic": user.profile_pic.name,
            "is_active": user.is_active,
            "is_staff": user.is_staff,
            "is_superuser": user.is_superuser,
            "password_usable": user.has_usable_password(),
            "last_login_present": user.last_login is not None,
            "groups": list(user.groups.values_list("name", flat=True)),
            "user_permissions": list(user.user_permissions.values_list("id", flat=True)),
        })
    for doctor in models["DoctorReg"].objects.select_related("admin", "specialization_id"):
        require(doctor.admin is not None and doctor.specialization_id is not None,
                "fixture_relation_missing")
        doc["DoctorReg"].append({
            "username": doctor.admin.username,
            "specialization": doctor.specialization_id.sname,
            "mobilenumber": doctor.mobilenumber,
        })
    # The canonical Appointment table is empty; any row has already been denied.
    return doc


def insert_fixture(models: dict, fixture: dict) -> None:
    specialties = {}
    users = {}
    for row in fixture["Specialization"]:
        specialty = models["Specialization"].objects.create(**row)
        specialties[row["sname"]] = specialty
    for row in fixture["CustomUser"]:
        fields = {key: value for key, value in row.items() if key not in (
            "password_usable", "last_login_present", "groups", "user_permissions")}
        user = models["CustomUser"](**fields)
        user.set_unusable_password()
        user.save(force_insert=True)
        users[row["username"]] = user
    for row in fixture["DoctorReg"]:
        models["DoctorReg"].objects.create(
            admin=users[row["username"]], specialization_id=specialties[row["specialization"]],
            mobilenumber=row["mobilenumber"],
        )
    for row in fixture["Page"]:
        models["Page"].objects.create(**row)


def database_identity(connection, expected_hostname: str) -> None:
    with connection.cursor() as cursor:
        cursor.execute("SELECT DATABASE(), CURRENT_USER(), @@hostname")
        name, user, hostname = cursor.fetchone()
    require(name == "asg_benchmark" and user.split("@", 1)[0] == "asg_bench"
            and hostname == expected_hostname, "connected_database_identity_mismatch")


def execute(expected_db_ip: str, expected_hostname: str, *, allow_seed: bool) -> dict:
    import os

    require(os.environ.get("DJANGO_SETTINGS_MODULE") == "docappsystem.settings_local"
            and os.environ.get("APP_ENV") == "local"
            and os.environ.get("USE_DOTENV") == "False"
            and os.environ.get("USE_S3") == "False", "django_environment_mismatch")
    import django

    django.setup()
    from django.apps import apps
    from django.conf import settings
    from django.db import connection, transaction

    config = connection.settings_dict
    require(config["ENGINE"] == "django.db.backends.mysql" and config["NAME"] == "asg_benchmark"
            and config["USER"] == "asg_bench" and config["HOST"] == "db"
            and str(config["PORT"]) == "3306" and not settings.USE_S3
            and settings.DEBUG is False, "django_database_configuration_mismatch")
    addresses = {item[4][0] for item in socket.getaddrinfo("db", 3306, type=socket.SOCK_STREAM)}
    require(addresses == {expected_db_ip}, "database_dns_mismatch")
    models = {name: apps.get_model("dasapp", name) for name in COUNTS}
    tables = {model._meta.db_table for model in models.values()}
    for name in ("groups", "user_permissions"):
        tables.add(models["CustomUser"]._meta.get_field(name).remote_field.through._meta.db_table)
    placeholders = ",".join(["%s"] * len(tables))
    try:
        database_identity(connection, expected_hostname)
        with connection.cursor() as cursor:
            cursor.execute("SELECT TABLE_NAME, ENGINE FROM information_schema.TABLES "
                           "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN (" + placeholders + ")",
                           sorted(tables))
            engines = dict(cursor.fetchall())
            require(engines == {table: "InnoDB" for table in tables}, "nontransactional_fixture_tables")
            cursor.execute("SELECT GET_LOCK('asg_benchmark_fixture_v1', 0)")
            require(cursor.fetchone() == (1,), "database_fixture_lock_unavailable")
        with transaction.atomic():
            result = seed_or_validate(lambda: project_fixture(models),
                                      lambda doc: insert_fixture(models, doc), allow_seed=allow_seed)
        # Re-read after COMMIT; do not report success on failed commit or projection.
        database_identity(connection, expected_hostname)
        confirmed = validate_fixture(project_fixture(models))
        require(result["sha256"] == confirmed["sha256"], "postcommit_fixture_mismatch")
        return {**result, "database": "asg_benchmark", "committed_projection_verified": True}
    finally:
        # Named lock is connection-scoped; closing releases it on every path.
        connection.close()
