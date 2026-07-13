"""
api/schemas.py — Pydantic Request/Response Schemas
===================================================
All Pydantic models for API input validation and response serialization.

يحتوي على جميع نماذج Pydantic للتحقق من المدخلات وتسلسل المخرجات.
Supports ZATCA e-invoicing v2.1.1: simplified invoices, standard invoices,
credit notes, debit notes, batch operations, and health checks.
"""

from __future__ import annotations

from decimal import Decimal

from pydantic import BaseModel, Field

from core.models import VatCategory


# ------------------------------------------------------------------ #
# Merchant / Invoice input
# ------------------------------------------------------------------ #
class MerchantIn(BaseModel):
    """بيانات البائع — Merchant (supplier) information"""

    name: str
    vat_number: str = Field(..., min_length=15, max_length=15)
    street: str
    building_number: str
    city: str
    postal_code: str
    district: str


class InvoiceLineIn(BaseModel):
    """بند فاتورة — Invoice line item input"""

    name: str
    quantity: Decimal
    unit_price: Decimal
    vat_category: VatCategory = VatCategory.STANDARD
    vat_rate: Decimal = Decimal("15.00")


class InvoiceCreateIn(BaseModel):
    """
    مدخل إنشاء فاتورة — Invoice creation input.

    Supports both simplified (B2C) and standard (B2B) invoice types.
    يدعم الفواتير المبسطة والضريبية القياسية.
    """

    merchant: MerchantIn
    lines: list[InvoiceLineIn]
    invoice_counter: int
    previous_invoice_hash: str
    invoice_type: str = "simplified"  # "simplified" | "standard" — نوع الفاتورة


class InvoiceOut(BaseModel):
    """مخرج فاتورة — Invoice creation response"""

    invoice_id: str
    uuid: str
    total_net_amount: Decimal
    total_vat_amount: Decimal
    total_with_vat: Decimal


# ------------------------------------------------------------------ #
# Key / CSR
# ------------------------------------------------------------------ #
class KeyOut(BaseModel):
    """مخرج إنشاء مفتاح — Key generation response"""

    key_id: str
    public_key_hex: str


class CSRRequestIn(BaseModel):
    """مدخل إنشاء CSR — CSR creation request"""

    key_id: str
    common_name: str
    organizational_unit: str  # اسم الفرع
    organization_name: str  # اسم المنشأة
    vat_number: str = Field(..., min_length=15, max_length=15)
    solution_name: str
    solution_version: str = "1.0"
    serial_number: str
    registered_address: str
    business_category: str
    invoice_type: str = "1100"
    country: str = "SA"


class CSROut(BaseModel):
    """مخرج CSR — CSR output"""

    csr_base64: str


# ------------------------------------------------------------------ #
# Onboarding (compliance / production CSID)
# ------------------------------------------------------------------ #
class ComplianceOnboardIn(BaseModel):
    """مدueblo onboarding compliance — Compliance onboarding input"""

    csr_base64: str
    otp: str


class ComplianceOnboardOut(BaseModel):
    """مخرج onboarding compliance — Compliance onboarding output"""

    request_id: str
    credentials_id: str  # مرجع داخلي يستخدم لاحقاً بدل تمرير الشهادة/السر بكل طلب


class ProductionOnboardIn(BaseModel):
    """مدخل onboarding production — Production onboarding input"""

    credentials_id: str  # ناتج compliance onboarding


class ProductionOnboardOut(BaseModel):
    """مخرج onboarding production — Production onboarding output"""

    credentials_id: str


# ------------------------------------------------------------------ #
# NEW: Renewal / تجديد الشهادة
# ------------------------------------------------------------------ #
class RenewalIn(BaseModel):
    """
    مدخل تجديد CSID — CSID renewal input.

    Renews an existing compliance CSID by generating a new CSR
    and calling ZATCA's renewal endpoint.
    """

    credentials_id: str  # compliance credentials to use
    key_id: str  # key for new CSR
    common_name: str
    organizational_unit: str
    organization_name: str
    vat_number: str
    solution_name: str
    solution_version: str = "1.0"
    serial_number: str
    registered_address: str
    business_category: str
    invoice_type: str = "1100"
    country: str = "SA"


class RenewalOut(BaseModel):
    """مخرج تجديد CSID — CSID renewal output"""

    credentials_id: str
    request_id: str


# ------------------------------------------------------------------ #
# NEW: Credit Note / إشعار دائن
# ------------------------------------------------------------------ #
class CreditNoteCreateIn(BaseModel):
    """
    مدخل إنشاء إشعار دائن — Credit note creation input.

    Creates a credit note that references an original invoice
    to reduce the amount owed (refunds or discounts).
    """

    merchant: MerchantIn
    lines: list[InvoiceLineIn]
    original_invoice_id: str  # reference to original invoice
    invoice_counter: int
    reason: str = "Refund"


# ------------------------------------------------------------------ #
# NEW: Debit Note / إشعار مدين
# ------------------------------------------------------------------ #
class DebitNoteCreateIn(BaseModel):
    """
    مدخل إنشاء إشعار مدين — Debit note creation input.

    Creates a debit note that references an original invoice
    to increase the amount owed (additional charges).
    """

    merchant: MerchantIn
    lines: list[InvoiceLineIn]
    original_invoice_id: str  # reference to original invoice
    invoice_counter: int
    reason: str = "Additional charges"


# ------------------------------------------------------------------ #
# NEW: Cancel Invoice / إلغاء فاتورة
# ------------------------------------------------------------------ #
class CancelInvoiceIn(BaseModel):
    """مدخل إلغاء فاتورة — Invoice cancellation input"""

    reason: str
    cancelled_by: str = "system"


# ------------------------------------------------------------------ #
# Signing / submission
# ------------------------------------------------------------------ #
class SignInvoiceIn(BaseModel):
    """
    مدخل توقيع فاتورة — Invoice signing input.

    Supports two modes:
    1. Legacy: certificate_signature_hex (hex-encoded raw signature)
    2. Modern: certificate_b64 (full X.509 certificate from CSID)

    Prefer certificate_b64 for new integrations.
    """

    key_id: str
    certificate_signature_hex: str = ""  # توقيع الشهادة (من CA/ZATCA) بصيغة hex — legacy
    certificate_b64: str | None = None  # شهادة X.509 كاملة بصيغة Base64 — preferred


class SignInvoiceOut(BaseModel):
    """مخرج توقيع فاتورة — Invoice signing output"""

    invoice_hash_b64: str
    qr_base64: str


class SubmitInvoiceIn(BaseModel):
    """مدخل إرسال فاتورة — Invoice submission input"""

    credentials_id: str


class SubmitInvoiceOut(BaseModel):
    """مخرج إرسال فاتورة — Invoice submission output"""

    zatca_response: dict


# ------------------------------------------------------------------ #
# NEW: Compliance Check QR / فحص QR
# ------------------------------------------------------------------ #
class ComplianceCheckQRIn(BaseModel):
    """مدخل فحص QR — QR code compliance check input"""

    credentials_id: str
    qr_base64: str


class ComplianceCheckQROut(BaseModel):
    """مخرج فحص QR — QR code compliance check output"""

    zatca_response: dict


# ------------------------------------------------------------------ #
# NEW: Health Check / فحص الصحة
# ------------------------------------------------------------------ #
class HealthCheckOut(BaseModel):
    """مخرج فحص الصحة — Health check response"""

    status: str
    version: str
    zatca_environment: str
    timestamp: str


# ------------------------------------------------------------------ #
# NEW: Batch Submit / الإرسال المجمع
# ------------------------------------------------------------------ #
class BatchSubmitItem(BaseModel):
    """عنصر إرسال مجمع — Single item in a batch submit"""

    invoice_id: str
    credentials_id: str
    operation: str = "report"  # "report" or "clear"


class BatchSubmitIn(BaseModel):
    """مدخل الإرسال المجمع — Batch submit input"""

    items: list[BatchSubmitItem]


class BatchSubmitOut(BaseModel):
    """مخرج الإرسال المجمع — Batch submit output"""

    results: list[dict]
    succeeded: int
    failed: int


# ------------------------------------------------------------------ #
# NEW: Structured Error Responses / ردود الأخطاء المنظمة
# ------------------------------------------------------------------ #
class ZatcaErrorOut(BaseModel):
    """خطأ ZATCA منظم — Structured ZATCA error for API responses"""

    category: str
    code: str
    message: str


class ErrorResponse(BaseModel):
    """رد خطأ منظم — Structured error response"""

    detail: str
    zatca_errors: list[ZatcaErrorOut] | None = None
