"""
core/zatca_client.py — Enhanced ZATCA REST HTTP Client
=========================================================
عميل REST محسّن للتكامل مع منصة فاتورة (ZATCA) - يغطي:

  1. إصدار compliance CSID (onboarding) باستخدام CSR + OTP
  2. تجديد compliance CSID (renewal) بـ CSR جديد + OTP
  3. فحص التوافق (compliance check) لفواتير عينة قبل الإنتاج
  4. فحص QR code للبائع والمشتري (compliance validation)
  5. تبديل compliance CSID إلى production CSID
  6. تجديد production CSID قبل انتهاء صلاحيته
  7. إلغاء شهادة CSID (revocation)
  8. إرسال الفواتير الفعلية:
       - reporting (فاتورة مبسطة B2C) -> POST /invoices/reporting/single
       - clearance  (فاتورة ضريبية B2B) -> POST /invoices/clearance/single

مرجع الـ endpoints (بوابة المطورين الرسمية لـ ZATCA):
  Sandbox:    https://gw-fatoora.zatca.gov.sa/e-invoicing/developer-portal
  Simulation: https://gw-fatoora.zatca.gov.sa/e-invoicing/simulation
  Production: https://gw-fatoora.zatca.gov.sa/e-invoicing/core

المميزات المضافة (Enhancements):
  - منطق إعادة المحاولة مع تأخير أسي (exponential backoff)
  - تسجيل مفصل للطلبات والردود (request/response logging)
  - توليد معرّف طلب (request ID) لتتبع الطلبات
  - قياس زمن الاستجابة (response time tracking)
  - تحليل الأخطاء المنظمة من ZATCA (ZatcaError parsing)
"""

from __future__ import annotations

import base64
import logging
import time
import uuid
from dataclasses import dataclass
from enum import Enum
from typing import Any

import requests

logger = logging.getLogger("zatca_client")


# ---------------------------------------------------------------------------
# ZatcaError — تم تعريفه في models.py؛ نعيد تعريفه هنا لتجنب الاعتمادية
# على import قد يسبب استيراد دائري (circular import)
# ---------------------------------------------------------------------------

@dataclass
class ZatcaError:
    """
    Structured error returned from ZATCA APIs or internal validation.
    خطأ منظم من واجهات ZATCA أو التحقق الداخلي
    """
    category: str          # e.g. "validation", "network", "zatca_api"
    code: str              # machine-readable code
    message: str           # human-readable (EN/AR) description

    def to_dict(self) -> dict[str, str]:
        """Serialize for API responses / تحويل إلى قاموس"""
        return {
            "category": self.category,
            "code": self.code,
            "message": self.message,
        }

    def __str__(self) -> str:
        return f"[{self.category}|{self.code}] {self.message}"


# ---------------------------------------------------------------------------
# parse_zatca_errors — تحليل الأخطاء المنظمة من ردود ZATCA
# ---------------------------------------------------------------------------

def parse_zatca_errors(response_payload: dict) -> list[ZatcaError]:
    """
    Extract structured ZatcaError objects from a ZATCA API response payload.

    يحلل حمولة رد ZATCA ويستخرج قائمة بكائنات ZatcaError المنظمة.

    Args:
        response_payload: The JSON payload returned by ZATCA on error.

    Returns:
        list[ZatcaError]: A list of structured error objects. Empty list if
        the payload does not contain a recognizable error structure.
    """
    errors: list[ZatcaError] = []

    # ZATCA error payloads may contain errors under various keys
    error_sources: list[list[dict] | dict] = []

    # Common ZATCA error response structures
    if isinstance(response_payload, dict):
        # Standard ZATCA error array under "errors"
        if "errors" in response_payload and isinstance(response_payload["errors"], list):
            error_sources.append(response_payload["errors"])
        # Single error object
        if "error" in response_payload and isinstance(response_payload["error"], dict):
            error_sources.append([response_payload["error"]])
        # "validationErrors" key (used by some ZATCA endpoints)
        if "validationErrors" in response_payload and isinstance(response_payload["validationErrors"], list):
            error_sources.append(response_payload["validationErrors"])
        # "warning" / "warnings"
        if "warnings" in response_payload and isinstance(response_payload["warnings"], list):
            error_sources.append(response_payload["warnings"])

    for source in error_sources:
        if not isinstance(source, list):
            continue
        for err in source:
            if not isinstance(err, dict):
                continue
            # ZATCA error objects typically have: code, message, category
            code = str(err.get("code", err.get("errorCode", "UNKNOWN")))
            message = str(err.get("message", err.get("errorMessage", err.get("description", "Unknown error"))))
            category = str(err.get("category", err.get("type", err.get("severity", "zatca_api"))))
            errors.append(ZatcaError(category=category, code=code, message=message))

    return errors


class ZatcaEnvironment(str, Enum):
    """بيئة ZATCA — ZATCA deployment environment"""
    SANDBOX = "sandbox"
    SIMULATION = "simulation"
    PRODUCTION = "production"


_BASE_URLS = {
    ZatcaEnvironment.SANDBOX: "https://gw-fatoora.zatca.gov.sa/e-invoicing/developer-portal",
    ZatcaEnvironment.SIMULATION: "https://gw-fatoora.zatca.gov.sa/e-invoicing/simulation",
    ZatcaEnvironment.PRODUCTION: "https://gw-fatoora.zatca.gov.sa/e-invoicing/core",
}


class ZatcaApiError(Exception):
    """
    يرفع عند رد غير ناجح (4xx/5xx) من منصة فاتورة، مع تفاصيل الرد الخام
    والأخطاء المنظمة المحللة (parsed structured errors).
    """

    def __init__(
        self,
        status_code: int,
        url: str,
        payload: Any,
        errors: list[ZatcaError] | None = None,
        request_id: str | None = None,
    ):
        self.status_code = status_code
        self.url = url
        self.payload = payload
        self.errors = errors or []
        self.request_id = request_id
        # Build a rich error message
        error_details = "; ".join(str(e) for e in self.errors) if self.errors else str(payload)
        super().__init__(
            f"ZATCA API error {status_code} على {url}"
            f"{' [req:' + request_id + ']' if request_id else ''}: {error_details}"
        )


@dataclass
class ComplianceCredentials:
    """ناتج خطوة onboarding الأولى (compliance CSID)."""
    request_id: str
    binary_security_token: str  # الشهادة (base64) - تُستخدم كـ username بالـ Basic Auth
    secret: str                 # تُستخدم كـ password بالـ Basic Auth


@dataclass
class ProductionCredentials:
    """ناتج الحصول على production CSID أو تجديده."""
    binary_security_token: str
    secret: str


class ZatcaClient:
    """
    عميل محسّن بدون حالة إضافية غير الاعتماديات (credentials) نفسها.
    Enhanced ZATCA HTTP client with retry logic, structured error parsing,
    request/response logging, and response-time tracking.

    استخدم compliance credentials أثناء الـ onboarding وفحص التوافق،
    ثم بدّلها لاحقاً بـ production credentials قبل إرسال الفواتير الحقيقية.
    """

    def __init__(
        self,
        environment: ZatcaEnvironment = ZatcaEnvironment.SANDBOX,
        binary_security_token: str | None = None,
        secret: str | None = None,
        timeout_seconds: int = 30,
        max_retries: int = 3,
        retry_base_delay: float = 1.0,
        retry_backoff_factor: float = 2.0,
    ):
        self.base_url = _BASE_URLS[environment]
        self.binary_security_token = binary_security_token
        self.secret = secret
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self.retry_base_delay = retry_base_delay
        self.retry_backoff_factor = retry_backoff_factor

    # ------------------------------------------------------------------ #
    # داخلي: توليد معرّف طلب فريد — Unique request ID generation
    # ------------------------------------------------------------------ #

    def _generate_request_id(self) -> str:
        """Generate a short unique request ID for tracing. / توليد معرّف طلب فريد"""
        return str(uuid.uuid4())[:12]

    # ------------------------------------------------------------------ #
    # داخلي: تأخير أسي بين محاولات إعادة الاتصال — Exponential backoff
    # ------------------------------------------------------------------ #

    def _backoff_delay(self, attempt: int) -> float:
        """
        Calculate delay for the given retry attempt.
        attempt=0 (first retry) -> base_delay
        attempt=1 (second retry) -> base_delay * backoff_factor
        attempt=2 (third retry)  -> base_delay * backoff_factor^2
        """
        return self.retry_base_delay * (self.retry_backoff_factor ** attempt)

    # ------------------------------------------------------------------ #
    # داخلي: تنفيذ الطلب مع الهيدرز والـ auth الصحيحة + إعادة المحاولة + تسجيل
    # ------------------------------------------------------------------ #

    def _request(
        self,
        method: str,
        path: str,
        json_body: dict | None = None,
        use_auth: bool = True,
        otp: str | None = None,
        binary_security_token: str | None = None,
        secret: str | None = None,
    ) -> dict:
        """
        Execute an HTTP request against the ZATCA API with:
          - Proper headers (Accept-Version, Accept-Language, etc.)
          - Basic Auth using provided (or instance) credentials
          - Exponential-backoff retry logic (up to max_retries)
          - Request/response logging with request IDs
          - Response-time tracking
          - Structured ZATCA error parsing on failure

        Args:
            method: HTTP method (GET, POST, etc.)
            path: API path (e.g., "/compliance")
            json_body: JSON request body
            use_auth: Whether to use Basic Auth
            otp: OTP header for onboarding endpoints
            binary_security_token: Override instance credentials (for multi-tenant)
            secret: Override instance credentials (for multi-tenant)

        Returns:
            dict: Parsed JSON response payload

        Raises:
            ZatcaApiError: On HTTP 4xx/5xx after all retries exhausted
            ValueError: If auth is required but credentials are missing
        """
        url = f"{self.base_url}{path}"
        request_id = self._generate_request_id()

        # Build headers / بناء الهيدرز
        headers: dict[str, str] = {
            "Accept": "application/json",
            "Accept-Language": "en",
            "Accept-Version": "V2",
            "Content-Type": "application/json",
            "X-Request-ID": request_id,  # Custom header for tracing (if ZATCA supports)
        }
        if otp is not None:
            headers["OTP"] = otp

        # Determine credentials to use / تحديد بيانات الاعتماد
        effective_token = binary_security_token or self.binary_security_token
        effective_secret = secret or self.secret

        auth = None
        if use_auth:
            if not effective_token or not effective_secret:
                raise ValueError(
                    "لازم تحدد binary_security_token و secret قبل استدعاء endpoint يحتاج auth | "
                    "You must provide binary_security_token and secret for authenticated endpoints"
                )
            auth = (effective_token, effective_secret)

        # Mask sensitive data for logging / إخفاء البيانات الحساسة في التسجيل
        auth_str = f"{effective_token[:8]}..." if effective_token and use_auth else "None"

        last_exception: Exception | None = None
        payload: dict[str, Any] = {}

        for attempt in range(self.max_retries + 1):
            start_time = time.time()
            try:
                # Log request / تسجيل الطلب
                logger.info(
                    "ZATCA request start",
                    extra={
                        "request_id": request_id,
                        "method": method,
                        "url": url,
                        "path": path,
                        "auth_preview": auth_str,
                        "attempt": attempt + 1,
                        "max_retries": self.max_retries,
                        "event": "zatca_request_start",
                    },
                )

                response = requests.request(
                    method,
                    url,
                    json=json_body,
                    headers=headers,
                    auth=auth,
                    timeout=self.timeout_seconds,
                )

                # Parse response / تحليل الرد
                try:
                    payload = response.json() if response.content else {}
                except ValueError:
                    payload = {"raw": response.text}

                duration_ms = (time.time() - start_time) * 1000

                if response.ok:
                    # Success — log and return / نجاح — تسجيل وإرجاع
                    logger.info(
                        "ZATCA request success",
                        extra={
                            "request_id": request_id,
                            "method": method,
                            "url": url,
                            "status_code": response.status_code,
                            "duration_ms": round(duration_ms, 2),
                            "attempt": attempt + 1,
                            "event": "zatca_request_success",
                        },
                    )
                    return payload

                # HTTP error — check if retryable / خطأ HTTP — هل يمكن إعادة المحاولة؟
                # Retry on 5xx server errors and 429 rate limit / إعادة المحاولة لأخطاء الخادم والتقييد
                is_retryable = response.status_code >= 500 or response.status_code == 429

                # Parse structured errors / تحليل الأخطاء المنظمة
                parsed_errors = parse_zatca_errors(payload)

                duration_ms = (time.time() - start_time) * 1000

                logger.warning(
                    "ZATCA request HTTP error",
                    extra={
                        "request_id": request_id,
                        "method": method,
                        "url": url,
                        "status_code": response.status_code,
                        "duration_ms": round(duration_ms, 2),
                        "attempt": attempt + 1,
                        "retryable": is_retryable,
                        "parsed_errors": [e.to_dict() for e in parsed_errors],
                        "event": "zatca_request_http_error",
                    },
                )

                if not is_retryable or attempt >= self.max_retries:
                    # Non-retryable or exhausted retries — raise / لا يمكن الإعادة أو نفدت المحاولات
                    raise ZatcaApiError(
                        status_code=response.status_code,
                        url=url,
                        payload=payload,
                        errors=parsed_errors,
                        request_id=request_id,
                    )

                # Retryable and attempts remain — wait and retry / يمكن الإعادة — انتظار ومحاولة
                delay = self._backoff_delay(attempt)
                logger.info(
                    "ZATCA request retrying",
                    extra={
                        "request_id": request_id,
                        "method": method,
                        "url": url,
                        "status_code": response.status_code,
                        "attempt": attempt + 1,
                        "next_attempt": attempt + 2,
                        "delay_seconds": round(delay, 2),
                        "event": "zatca_request_retry",
                    },
                )
                time.sleep(delay)

            except requests.exceptions.Timeout as exc:
                duration_ms = (time.time() - start_time) * 1000
                last_exception = exc
                logger.warning(
                    "ZATCA request timeout",
                    extra={
                        "request_id": request_id,
                        "method": method,
                        "url": url,
                        "duration_ms": round(duration_ms, 2),
                        "attempt": attempt + 1,
                        "timeout_seconds": self.timeout_seconds,
                        "event": "zatca_request_timeout",
                    },
                )
                if attempt >= self.max_retries:
                    raise ZatcaApiError(
                        status_code=0,
                        url=url,
                        payload={"error": f"Request timeout after {self.timeout_seconds}s"},
                        errors=[ZatcaError("network", "TIMEOUT", str(exc))],
                        request_id=request_id,
                    ) from exc
                delay = self._backoff_delay(attempt)
                time.sleep(delay)

            except requests.exceptions.ConnectionError as exc:
                duration_ms = (time.time() - start_time) * 1000
                last_exception = exc
                logger.warning(
                    "ZATCA request connection error",
                    extra={
                        "request_id": request_id,
                        "method": method,
                        "url": url,
                        "duration_ms": round(duration_ms, 2),
                        "attempt": attempt + 1,
                        "event": "zatca_request_connection_error",
                    },
                )
                if attempt >= self.max_retries:
                    raise ZatcaApiError(
                        status_code=0,
                        url=url,
                        payload={"error": f"Connection error: {exc}"},
                        errors=[ZatcaError("network", "CONNECTION_ERROR", str(exc))],
                        request_id=request_id,
                    ) from exc
                delay = self._backoff_delay(attempt)
                time.sleep(delay)

        # If we somehow exit the loop without returning or raising / إذا خرجنا من الحلقة بدون رفع خطأ
        if last_exception:
            raise ZatcaApiError(
                status_code=0,
                url=url,
                payload={"error": str(last_exception)},
                errors=[ZatcaError("network", "UNKNOWN", str(last_exception))],
                request_id=request_id,
            ) from last_exception

        return payload  # fallback (should not reach here)

    # ------------------------------------------------------------------ #
    # 1) Onboarding: إصدار compliance CSID
    # ------------------------------------------------------------------ #

    def issue_compliance_csid(self, csr_base64: str, otp: str) -> ComplianceCredentials:
        """
        POST /compliance
        يحتاج هيدر OTP (السداسي المولّد من حساب Fatoora Portal)
        وجسم JSON فيه csr. لا يحتاج Basic Auth (هذه أول خطوة بالتكامل).

        Issue compliance CSID using CSR + OTP (first onboarding step).
        """
        payload = self._request(
            "POST",
            "/compliance",
            json_body={"csr": csr_base64},
            use_auth=False,
            otp=otp,
        )
        return ComplianceCredentials(
            request_id=str(payload["requestID"]),
            binary_security_token=payload["binarySecurityToken"],
            secret=payload["secret"],
        )

    # ------------------------------------------------------------------ #
    # 2) فحص التوافق (compliance check) لعينات فواتير قبل الإنتاج
    # ------------------------------------------------------------------ #

    def check_compliance_invoice(
        self,
        invoice_uuid: str,
        invoice_hash_b64: str,
        signed_invoice_xml_b64: str,
        binary_security_token: str,
        secret: str,
    ) -> dict:
        """
        POST /compliance/invoices
        يُستدعى عدة مرات بأنواع فواتير مختلفة (standard/simplified, invoice/credit/debit)
        باستخدام compliance credentials الناتجة من issue_compliance_csid.

        Submit a sample invoice for compliance validation before production.
        """
        return self._request(
            "POST",
            "/compliance/invoices",
            json_body={
                "invoiceHash": invoice_hash_b64,
                "uuid": invoice_uuid,
                "invoice": signed_invoice_xml_b64,
            },
            binary_security_token=binary_security_token,
            secret=secret,
        )

    # ------------------------------------------------------------------ #
    # 3) تبديل compliance CSID إلى production CSID
    # ------------------------------------------------------------------ #

    def issue_production_csid(
        self,
        compliance_request_id: str,
        binary_security_token: str,
        secret: str,
    ) -> ProductionCredentials:
        """
        POST /production/csids
        يُستدعى مرة واحدة بعد اجتياز كل فحوصات compliance بنجاح.

        Exchange compliance CSID for production CSID after passing all checks.
        The json_body uses "compliance_request_id" as per ZATCA API docs.
        """
        payload = self._request(
            "POST",
            "/production/csids",
            json_body={"compliance_request_id": compliance_request_id},
            binary_security_token=binary_security_token,
            secret=secret,
        )

        return ProductionCredentials(
            binary_security_token=payload["binarySecurityToken"],
            secret=payload["secret"],
        )

    # ------------------------------------------------------------------ #
    # 4) تجديد production CSID — Renew production CSID
    # ------------------------------------------------------------------ #

    def renew_production_csid(
        self,
        compliance_request_id: str,
        binary_security_token: str,
        secret: str,
    ) -> ProductionCredentials:
        """
        POST /production/renewal
        يُستخدم لتجديد CSID منتهي الصلاحية قبل انتهائه.

        Renew a production CSID that is approaching expiry.
        Same authentication flow as issue_production_csid but calls
        the renewal endpoint instead.

        Args:
            compliance_request_id: The compliance request ID from onboarding.
            binary_security_token: Current production binary security token.
            secret: Current production secret.

        Returns:
            ProductionCredentials with the renewed token and secret.
        """
        payload = self._request(
            "POST",
            "/production/renewal",
            json_body={"compliance_request_id": compliance_request_id},
            binary_security_token=binary_security_token,
            secret=secret,
        )

        return ProductionCredentials(
            binary_security_token=payload["binarySecurityToken"],
            secret=payload["secret"],
        )

    # ------------------------------------------------------------------ #
    # 5) فحص QR code المشتري — Validate buyer QR code
    # ------------------------------------------------------------------ #

    def check_compliance_buyer_qr(
        self,
        binary_security_token: str,
        secret: str,
        qr_base64: str,
    ) -> dict:
        """
        POST /compliance/qr/buyer
        التحقق من صحة QR code الخاص بالمشتري كجزء من فحوصات التوافق.

        Validate a buyer QR code as part of compliance checks.

        Args:
            binary_security_token: Compliance CSID binary security token.
            secret: Compliance CSID secret.
            qr_base64: Base64-encoded QR code string to validate.

        Returns:
            dict: ZATCA validation response with status and details.
        """
        return self._request(
            "POST",
            "/compliance/qr/buyer",
            json_body={"qr": qr_base64},
            binary_security_token=binary_security_token,
            secret=secret,
        )

    # ------------------------------------------------------------------ #
    # 6) فحص QR code البائع — Validate seller QR code
    # ------------------------------------------------------------------ #

    def check_compliance_seller_qr(
        self,
        binary_security_token: str,
        secret: str,
        qr_base64: str,
    ) -> dict:
        """
        POST /compliance/qr/seller
        التحقق من صحة QR code الخاص بالبائع كجزء من فحوصات التوافق.

        Validate a seller QR code as part of compliance checks.

        Args:
            binary_security_token: Compliance CSID binary security token.
            secret: Compliance CSID secret.
            qr_base64: Base64-encoded QR code string to validate.

        Returns:
            dict: ZATCA validation response with status and details.
        """
        return self._request(
            "POST",
            "/compliance/qr/seller",
            json_body={"qr": qr_base64},
            binary_security_token=binary_security_token,
            secret=secret,
        )

    # ------------------------------------------------------------------ #
    # 7) إلغاء شهادة CSID — Revoke CSID certificate
    # ------------------------------------------------------------------ #

    def revoke_csid(
        self,
        binary_security_token: str,
        secret: str,
        reason: str = "compromised",
    ) -> dict:
        """
        POST /csids/revoke
        إلغاء شهادة CSID (مثلاً عند اكتشاف اختراق أو عدم حاجة للشهادة).

        Revoke a CSID certificate (e.g., when compromised or no longer needed).

        Args:
            binary_security_token: The CSID binary security token to revoke.
            secret: The CSID secret.
            reason: Revocation reason (default: "compromised").

        Returns:
            dict: ZATCA revocation confirmation response.
        """
        return self._request(
            "POST",
            "/csids/revoke",
            json_body={"reason": reason},
            binary_security_token=binary_security_token,
            secret=secret,
        )

    # ------------------------------------------------------------------ #
    # 8) تجديد compliance CSID بـ CSR جديد — Renew compliance CSID
    # ------------------------------------------------------------------ #

    def renew_csid(
        self,
        csr_base64: str,
        otp: str,
        current_binary_security_token: str,
        current_secret: str,
    ) -> ComplianceCredentials:
        """
        POST /csids/renewal
        تجديد شهادة compliance CSID باستخدام CSR جديد + OTP.

        Renew compliance CSID with a new CSR (Certificate Signing Request).
        This generates fresh compliance credentials that can then be
        exchanged for new production credentials.

        Args:
            csr_base64: Base64-encoded CSR for the new key pair.
            otp: OTP from Fatoora Portal.
            current_binary_security_token: Current (expiring) CSID token.
            current_secret: Current (expiring) CSID secret.

        Returns:
            ComplianceCredentials with the renewed request ID, token, and secret.
        """
        payload = self._request(
            "POST",
            "/csids/renewal",
            json_body={"csr": csr_base64},
            otp=otp,
            binary_security_token=current_binary_security_token,
            secret=current_secret,
        )

        return ComplianceCredentials(
            request_id=str(payload["requestID"]),
            binary_security_token=payload["binarySecurityToken"],
            secret=payload["secret"],
        )

    # ------------------------------------------------------------------ #
    # 9) إرسال فاتورة فعلية - reporting (مبسطة B2C)
    # ------------------------------------------------------------------ #

    def report_invoice(
        self,
        invoice_uuid: str,
        invoice_hash_b64: str,
        signed_invoice_xml_b64: str,
    ) -> dict:
        """
        POST /invoices/reporting/single
        للفواتير المبسطة (B2C) - reporting خلال 24 ساعة.
        استخدم production credentials (self.binary_security_token / self.secret) قبل الاستدعاء.

        Submit a simplified (B2C) invoice for reporting (within 24 hours).
        """
        return self._request(
            "POST",
            "/invoices/reporting/single",
            json_body={
                "invoiceHash": invoice_hash_b64,
                "uuid": invoice_uuid,
                "invoice": signed_invoice_xml_b64,
            },
        )

    # ------------------------------------------------------------------ #
    # 10) إرسال فاتورة فعلية - clearance (ضريبية B2B)
    # ------------------------------------------------------------------ #

    def clear_invoice(
        self,
        invoice_uuid: str,
        invoice_hash_b64: str,
        signed_invoice_xml_b64: str,
    ) -> dict:
        """
        POST /invoices/clearance/single
        للفواتير الضريبية القياسية (B2B) - clearance فوري، لازم رد ناجح
        (يحتوي القيمة الموقّعة مركزياً من ZATCA) قبل تسليم الفاتورة للعميل.

        Submit a standard (B2B) invoice for clearance (real-time).
        Must receive a successful response containing ZATCA's signed value
        before delivering the invoice to the customer.
        """
        return self._request(
            "POST",
            "/invoices/clearance/single",
            json_body={
                "invoiceHash": invoice_hash_b64,
                "uuid": invoice_uuid,
                "invoice": signed_invoice_xml_b64,
            },
        )


# ---------------------------------------------------------------------------
# Helper: تحويل XML إلى base64 — Convert XML bytes to base64 string
# ---------------------------------------------------------------------------

def xml_to_base64(xml_bytes: bytes) -> str:
    """
    Encode XML bytes to a base64 ASCII string for ZATCA API submission.
    ترميز بايتات XML إلى سلسلة base64 لإرسالها لواجهة ZATCA.
    """
    return base64.b64encode(xml_bytes).decode("ascii")
