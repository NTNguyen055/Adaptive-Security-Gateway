"""Application logging privacy contracts; synthetic data, no live Redis or DB."""

from unittest.mock import patch

from django.test import RequestFactory, SimpleTestCase, override_settings

from docappsystem.login_accounting import AccountingError, Admission, LoginAccounting
from docappsystem.views import doLogin


EMAIL = "asg-private-email@example.invalid"
PASSWORD = "ASG_PRIVATE_PASSWORD_2026"
PEER = "192.0.2.27"
TOKEN = "a" * 32
CANARY = "ASG_PRIVATE_REDIS_RESULT_2026\nFORGED_LOG_LINE"


@override_settings(LOGIN_ACCOUNTING_ENABLED=True)
class LoginLoggingPrivacyTests(SimpleTestCase):
    def setUp(self):
        self.factory = RequestFactory()

    def request(self):
        return self.factory.post(
            "/doLogin/",
            {"email": EMAIL, "password": PASSWORD},
            HTTP_X_REAL_IP=PEER,
        )

    def assert_private_failure(self, response, captured, expected_message):
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response["Cache-Control"], "no-store")
        self.assertNotIn("X-Login-Status", response)
        self.assertNotIn("X-Login-Accounting", response)
        self.assertNotIn("X-Login-Alert", response)
        self.assertEqual(len(captured.records), 1)

        record = captured.records[0]
        self.assertEqual(record.getMessage(), expected_message)
        self.assertIsNone(record.exc_info)
        self.assertIsNone(record.stack_info)
        self.assertFalse(record.args)

        output = "\n".join(captured.output)
        for value in (EMAIL, PASSWORD, PEER, TOKEN, CANARY, "FORGED_LOG_LINE"):
            self.assertNotIn(value, output)
            self.assertNotIn(value, response.content.decode())

    @patch("docappsystem.views.EmailBackEnd.authenticate")
    @patch("docappsystem.views.LoginAccounting")
    def test_admission_exception_does_not_export_cause(self, mock_accounting, auth):
        def fail(*args):
            try:
                raise ValueError(CANARY)
            except ValueError as exc:
                raise AccountingError("Admission state unavailable") from exc

        mock_accounting.return_value.admit.side_effect = fail

        with self.assertLogs("docappsystem.views", level="ERROR") as captured:
            response = doLogin(self.request())

        self.assert_private_failure(response, captured, "[LOGIN_ACCOUNTING] Admission failed")
        auth.assert_not_called()
        mock_accounting.return_value.finalize.assert_not_called()

    @patch("docappsystem.views.login")
    @patch("docappsystem.views.EmailBackEnd.authenticate", return_value=object())
    @patch("docappsystem.views.LoginAccounting")
    def test_finalization_exception_does_not_export_cause(self, mock_accounting, auth, login):
        accounting = mock_accounting.return_value
        accounting.admit.return_value = Admission("ADMITTED", TOKEN)

        def fail(*args):
            try:
                raise ValueError(CANARY)
            except ValueError as exc:
                raise AccountingError("Finalization state unavailable") from exc

        accounting.finalize.side_effect = fail

        with self.assertLogs("docappsystem.views", level="ERROR") as captured:
            response = doLogin(self.request())

        self.assert_private_failure(response, captured, "[LOGIN_ACCOUNTING] Finalization failed")
        auth.assert_called_once()
        login.assert_not_called()

    @patch("docappsystem.views.login")
    @patch("docappsystem.views.EmailBackEnd.authenticate", return_value=object())
    @patch("docappsystem.views.LoginAccounting")
    def test_unexpected_finalization_does_not_export_result(self, mock_accounting, auth, login):
        accounting = mock_accounting.return_value
        accounting.admit.return_value = Admission("ADMITTED", TOKEN)
        accounting.finalize.return_value = CANARY

        with self.assertLogs("docappsystem.views", level="ERROR") as captured:
            response = doLogin(self.request())

        self.assert_private_failure(
            response, captured, "[LOGIN_ACCOUNTING] Unexpected finalization"
        )
        auth.assert_called_once()
        login.assert_not_called()


class AccountingErrorPrivacyTests(SimpleTestCase):
    def setUp(self):
        with patch("docappsystem.login_accounting.redis.Redis.from_url") as connect:
            connect.return_value.connection_pool.connection_kwargs = {"db": 0}
            self.accounting = LoginAccounting(redis_url="redis://unused.invalid:6379/0")

    def test_unexpected_admission_result_has_fixed_error(self):
        self.accounting.redis.eval.return_value = CANARY

        with self.assertRaises(AccountingError) as caught:
            self.accounting.admit(PEER, EMAIL)

        self.assertEqual(str(caught.exception), "Unexpected admission result")

    def test_unexpected_finalization_result_has_fixed_error(self):
        self.accounting.redis.eval.return_value = CANARY

        with self.assertRaises(AccountingError) as caught:
            self.accounting.finalize(PEER, EMAIL, TOKEN, "success")

        self.assertEqual(str(caught.exception), "Finalization not confirmed")

    def test_non_string_finalization_result_fails_closed(self):
        for value in (None, 42, b"OK:SUCCESS", ["OK:SUCCESS"]):
            with self.subTest(value=value):
                self.accounting.redis.eval.return_value = value

                with self.assertRaises(AccountingError) as caught:
                    self.accounting.finalize(PEER, EMAIL, TOKEN, "success")

                self.assertEqual(str(caught.exception), "Finalization not confirmed")
