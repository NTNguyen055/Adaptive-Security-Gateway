"""Component check. Replay admission gates a real Django view backed by in-memory SQLite."""
import csv
from datetime import date,timedelta
import json
import secrets
import sys

from run_p64h import lab,verify


def main():
    verify()
    sys.path.insert(0,str(lab.REPO/"docappsystem"))
    import django
    from django.conf import settings
    settings.configure(SECRET_KEY=secrets.token_hex(32),ROOT_URLCONF=__name__,USE_TZ=True,
        AUTH_USER_MODEL="dasapp.CustomUser",ALLOWED_HOSTS=["testserver"],
        INSTALLED_APPS=["django.contrib.auth","django.contrib.contenttypes","dasapp"],
        MIDDLEWARE=["django.contrib.sessions.middleware.SessionMiddleware",
                    "django.contrib.messages.middleware.MessageMiddleware"],
        SESSION_ENGINE="django.contrib.sessions.backends.cache",
        DATABASES={"default":{"ENGINE":"django.db.backends.sqlite3","NAME":":memory:"}})
    django.setup()
    from django.db import connection
    from django.test import Client
    from django.urls import path
    from dasapp.models import DoctorReg,Specialization,CustomUser,Appointment
    from docappsystem.userviews import create_appointment
    global urlpatterns
    urlpatterns=[path("appointment/",create_appointment,name="appointment")]
    with connection.schema_editor() as editor:
        for model in (CustomUser,Specialization,DoctorReg,Appointment):
            editor.create_model(model)
    doctor=DoctorReg.objects.create(specialization_id=Specialization.objects.create(sname="test"),
                                    mobilenumber="0000000000")
    def book(tag):
        data=dict(fullname=tag,email="test@example.invalid",mobilenumber="0000000000",
                  date_of_appointment=(date.today()+timedelta(days=7)).isoformat(),
                  time_of_appointment="10:00",doctor_id=doctor.pk,additional_msg="lab")
        response=Client().post("/appointment/",data)
        return response.status_code==302 and Appointment.objects.filter(
            fullname=tag,doctor_id=doctor,date_of_appointment=data["date_of_appointment"],
            time_of_appointment="10:00").count()==1
    assert book("control")
    with open("business.csv","x",newline="") as out, open("replay.jsonl") as src:
        w=csv.writer(out,lineterminator="\n")
        w.writerow(["version","seed","admitted","completed"])
        for c in map(json.loads,src):
            if c["scenario"]=="E1D":
                allowed=all(t["code"]==200 for t in c["rows"])
                tag=c["version"]+str(c["seed"])
                w.writerow([c["version"],c["seed"],int(allowed),int(allowed and book(tag))])


if __name__=="__main__":
    main()
