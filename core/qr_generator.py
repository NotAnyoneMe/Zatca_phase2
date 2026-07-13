"""
ZATCA QR Code Generator
مولد رمز الاستجابة السريعة (QR) لـ ZATCA

Generates TLV-encoded QR codes for ZATCA e-invoices including
simplified invoices, standard invoices, credit notes, and debit notes.
Follows ZATCA API v2.1.1 specifications.
"""

import base64
import logging
from dataclasses import dataclass
from decimal import Decimal

logger = logging.getLogger(__name__)

# ────────────────────────────────────────────────
#  الثوابت / Constants
# ────────────────────────────────────────────────

# الحد الأقصى لطول QR في ZATCA v2.1.1 / Max QR length per ZATCA v2.1.1
ZATCA_MAX_QR_LENGTH = 750

# الحد القديم (للتوافق) / Legacy max length
ZATCA_LEGACY_MAX_QR_LENGTH = 700


# ────────────────────────────────────────────────
#  استثناءات / Exceptions
# ────────────────────────────────────────────────

class QrValidationError(ValueError):
    """
    استثناء يُرفع عند فشل التحقق من صلاحية QR.
    Raised when QR code validation fails (e.g., exceeds max length).
    """
    pass


# ────────────────────────────────────────────────
#  نماذج البيانات / Data Models
# ────────────────────────────────────────────────

@dataclass
class QrTag6to9Data:
    """بيانات الأمان للـ QR (تاجات 6-9) / Security data for QR tags 6-9"""
    invoice_hash: bytes
    ecdsa_signature: bytes
    ecdsa_public_key: bytes
    certificate_signature: bytes


# ────────────────────────────────────────────────
#  TLV Encoding
# ────────────────────────────────────────────────

def _encode_tlv_field(tag: int, value: bytes) -> bytes:
    """
    يُشفّر حقل TLV (Tag-Length-Value).
    TLV field encoder per ZATCA specification.

    Tag: بايت واحد (1-9)
    Length: بايت واحد (الحد الأقصى 255)
    Value: البيانات الخام
    """
    if len(value) > 255:
        raise ValueError(f"قيمة التاج {tag} أطول من 255 بايت - غير مسموح بصيغة TLV")
    return bytes([tag]) + bytes([len(value)]) + value


# ────────────────────────────────────────────────
#  البيانات الأساسية (تاجات 1-5) / Basic TLV (Tags 1-5)
# ────────────────────────────────────────────────

def build_basic_tlv_field(
    seller_name: str,
    vat_number: str,
    issue_datetime_iso: str,
    total_with_vat: Decimal,
    vat_amount: Decimal
) -> bytes:
    """
    يبني الحقول الأساسية TLV (تاجات 1-5).
    Builds basic TLV fields (tags 1-5) for QR code.

    Tag 1: اسم البائع
    Tag 2: الرقم الضريبي
    Tag 3: تاريخ ووقت الإصدار (ISO 8601)
    Tag 4: الإجمالي شامل الضريبة
    Tag 5: مبلغ الضريبة
    """
    fields = [
        _encode_tlv_field(1, seller_name.encode("utf-8")),
        _encode_tlv_field(2, vat_number.encode("utf-8")),
        _encode_tlv_field(3, issue_datetime_iso.encode("utf-8")),
        _encode_tlv_field(4, str(total_with_vat).encode("utf-8")),
        _encode_tlv_field(5, str(vat_amount).encode("utf-8"))
    ]
    return b"".join(fields)


# ────────────────────────────────────────────────
#  بيانات الأمان (تاجات 6-9) / Security TLV (Tags 6-9)
# ────────────────────────────────────────────────

def build_security_tlv_fields(security_data: QrTag6to9Data) -> bytes:
    """
    يبني حقول الأمان TLV (تاجات 6-9).
    Builds security TLV fields (tags 6-9) for QR code.

    Tag 6: تجزئة الفاتورة (SHA-256)
    Tag 7: توقيع ECDSA
    Tag 8: المفتاح العام EC
    Tag 9: توقيع الشهادة (من CA)
    """
    fields = [
        _encode_tlv_field(6, security_data.invoice_hash),
        _encode_tlv_field(7, security_data.ecdsa_signature),
        _encode_tlv_field(8, security_data.ecdsa_public_key),
        _encode_tlv_field(9, security_data.certificate_signature)
    ]
    return b"".join(fields)


# ────────────────────────────────────────────────
#  بيانات الإشعار (تاج 10) / Note Reference TLV (Tag 10)
# ────────────────────────────────────────────────

def build_note_reference_tlv_field(
    original_invoice_id: str
) -> bytes:
    """
    يبني تاج 10: مرجع الفاتورة الأصلية.
    Builds tag 10: reference to original invoice (for credit/debit notes).

    Tag 10: رقم الفاتورة الأصلية المُشار إليها
    """
    return _encode_tlv_field(10, original_invoice_id.encode("utf-8"))


# ────────────────────────────────────────────────
#  التحقق من صلاحية QR / QR Validation
# ────────────────────────────────────────────────

def _validate_qr_length(encoded: str, max_length: int = ZATCA_MAX_QR_LENGTH) -> None:
    """
    يتحقق من أن طول QR لا يتجاوز الحد المسموح.
    Validates that QR code length does not exceed the maximum allowed.

    Args:
        encoded: نص QR المرموز بـ Base64
        max_length: الحد الأقصى (افتراضياً 750 لـ v2.1.1)

    Raises:
        QrValidationError: إذا تجاوز الطول الحد
    """
    if len(encoded) > max_length:
        raise QrValidationError(
            f"طول QR ({len(encoded)} حرف) تجاوز الحد الأقصى {max_length} حرف - "
            f"راجع أطوال البيانات المدخلة / "
            f"QR length ({len(encoded)} chars) exceeds maximum {max_length} chars"
        )


# ────────────────────────────────────────────────
#  مولدات QR الرئيسية / Main QR Generators
# ────────────────────────────────────────────────

def generate_zatca_qr_base64(
    seller_name: str,
    vat_number: str,
    issue_datetime_iso: str,
    total_with_vat: Decimal,
    vat_amount: Decimal,
    security_data: QrTag6to9Data | None = None
) -> str:
    """
    يولد QR Base64 لفاتورة مبسطة أو قياسية.
    Generates Base64 QR code for simplified or standard invoices.

    Tags 1-5: بيانات أساسية (البائع، الضريبة، المبلغ، ...)
    Tags 6-9: بيانات أمان (تجزئة، توقيع، مفتاح عام)

    Args:
        seller_name: اسم البائع
        vat_number: الرقم الضريبي
        issue_datetime_iso: التاريخ والوقت بصيغة ISO 8601
        total_with_vat: الإجمالي شامل الضريبة
        vat_amount: مبلغ الضريبة
        security_data: بيانات الأمان (تاجات 6-9) - اختياري

    Returns:
        نص QR مرمّز بـ Base64

    Raises:
        QrValidationError: إذا تجاوز طول QR الحد المسموح (750 حرف لـ v2.1.1)
    """
    basic = build_basic_tlv_field(
        seller_name, vat_number, issue_datetime_iso, total_with_vat, vat_amount
    )

    if security_data is None:
        payload = basic
    else:
        security = build_security_tlv_fields(security_data)
        payload = basic + security

    encoded = base64.b64encode(payload).decode("ascii")
    _validate_qr_length(encoded)
    return encoded


def generate_credit_note_qr_base64(
    seller_name: str,
    vat_number: str,
    issue_datetime_iso: str,
    total_with_vat: Decimal,
    vat_amount: Decimal,
    original_invoice_id: str,
    security_data: QrTag6to9Data | None = None
) -> str:
    """
    يولد QR Base64 لإشعار دائن (Credit Note).
    Generates Base64 QR code for credit notes.

    يتضمن تاج 10 إضافي: مرجع الفاتورة الأصلية.
    Includes additional tag 10: reference to original invoice.

    Tags 1-5: بيانات أساسية
    Tags 6-9: بيانات أمان
    Tag 10: رقم الفاتورة الأصلية

    Args:
        seller_name: اسم البائع
        vat_number: الرقم الضريبي
        issue_datetime_iso: التاريخ والوقت بصيغة ISO 8601
        total_with_vat: الإجمالي شامل الضريبة
        vat_amount: مبلغ الضريبة
        original_invoice_id: رقم الفاتورة الأصلية
        security_data: بيانات الأمان (تاجات 6-9) - اختياري

    Returns:
        نص QR مرمّز بـ Base64

    Raises:
        QrValidationError: إذا تجاوز طول QR الحد المسموح
    """
    basic = build_basic_tlv_field(
        seller_name, vat_number, issue_datetime_iso, total_with_vat, vat_amount
    )

    # تاج 10: مرجع الفاتورة الأصلية / Tag 10: original invoice reference
    note_ref = build_note_reference_tlv_field(original_invoice_id)

    if security_data is None:
        payload = basic + note_ref
    else:
        security = build_security_tlv_fields(security_data)
        payload = basic + security + note_ref

    encoded = base64.b64encode(payload).decode("ascii")
    _validate_qr_length(encoded)
    return encoded


def generate_debit_note_qr_base64(
    seller_name: str,
    vat_number: str,
    issue_datetime_iso: str,
    total_with_vat: Decimal,
    vat_amount: Decimal,
    original_invoice_id: str,
    security_data: QrTag6to9Data | None = None
) -> str:
    """
    يولد QR Base64 لإشعار مدين (Debit Note).
    Generates Base64 QR code for debit notes.

    يتضمن تاج 10 إضافي: مرجع الفاتورة الأصلية.
    Includes additional tag 10: reference to original invoice.

    Tags 1-5: بيانات أساسية
    Tags 6-9: بيانات أمان
    Tag 10: رقم الفاتورة الأصلية

    Args:
        seller_name: اسم البائع
        vat_number: الرقم الضريبي
        issue_datetime_iso: التاريخ والوقت بصيغة ISO 8601
        total_with_vat: الإجمالي شامل الضريبة
        vat_amount: مبلغ الضريبة
        original_invoice_id: رقم الفاتورة الأصلية
        security_data: بيانات الأمان (تاجات 6-9) - اختياري

    Returns:
        نص QR مرمّز بـ Base64

    Raises:
        QrValidationError: إذا تجاوز طول QR الحد المسموح
    """
    basic = build_basic_tlv_field(
        seller_name, vat_number, issue_datetime_iso, total_with_vat, vat_amount
    )

    # تاج 10: مرجع الفاتورة الأصلية / Tag 10: original invoice reference
    note_ref = build_note_reference_tlv_field(original_invoice_id)

    if security_data is None:
        payload = basic + note_ref
    else:
        security = build_security_tlv_fields(security_data)
        payload = basic + security + note_ref

    encoded = base64.b64encode(payload).decode("ascii")
    _validate_qr_length(encoded)
    return encoded


# ────────────────────────────────────────────────
#  دوال مساعدة / Helper Functions
# ────────────────────────────────────────────────

def validate_qr_base64(qr_base64: str) -> dict:
    """
    يُحقّق من QR ويستخرج بيانات TLV منه.
    Validates and decodes TLV data from a Base64 QR code.

    Args:
        qr_base64: نص QR المرموز بـ Base64

    Returns:
        قاموس ببيانات TLV المستخرجة

    Raises:
        QrValidationError: إذا كانت البيانات غير صالحة
    """
    try:
        payload = base64.b64decode(qr_base64)
    except Exception as exc:
        raise QrValidationError(f"Base64 غير صالح: {exc}") from exc

    result = {}
    idx = 0
    while idx < len(payload):
        if idx + 2 > len(payload):
            raise QrValidationError("بيانات TLV غير كاملة / Incomplete TLV data")
        tag = payload[idx]
        length = payload[idx + 1]
        if idx + 2 + length > len(payload):
            raise QrValidationError(f"طول قيمة تاج {tag} يتجاوز البيانات المتاحة")
        value = payload[idx + 2:idx + 2 + length]
        result[tag] = value
        idx += 2 + length

    # التحقق من وجود التاجات الإلزامية (1-5)
    for required_tag in range(1, 6):
        if required_tag not in result:
            raise QrValidationError(f"التاج الإلزامي {required_tag} غير موجود")

    return result
