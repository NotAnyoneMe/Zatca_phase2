"""
core/models.py — ZATCA E-Invoicing Data Models
================================================
Enhanced data models for Saudi ZATCA e-invoicing (Fatoorah) v2.1.1.

يحتوي على جميع نماذج البيانات الأساسية للفوترة الإلكترونية
Include: Invoice types, statuses, lines, merchant info,
credit/debit notes, and structured error handling.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal, ROUND_HALF_UP
from enum import Enum
from typing import Optional


# ---------------------------------------------------------------------------
# Enums / أنواع البيانات المحددة
# ---------------------------------------------------------------------------

class VatCategory(str, Enum):
    """ZATCA VAT category code — رمز فئة الضريبة"""
    STANDARD = "S"       # ضريبة القيمة المضافة العادية 15%
    ZERO = "Z"           # الصفرية
    EXEMPT = "E"         # المعفاة
    OUT_OF_SCOPE = "O"   # خارج نطاق الضريبة


class InvoiceType(int, Enum):
    """
    UNECE 1001 invoice type code per ZATCA v2.1.1.
    رمز نوع الفاتورة حسب معيار ZATCA
    """
    SIMPLIFIED = 388   # فاتورة مبسطة (B2C)
    STANDARD = 389     # فاتورة ضريبية (B2B)
    CREDIT_NOTE = 381  # إشعار دائن
    DEBIT_NOTE = 383   # إشعار مدين


class InvoiceStatus(str, Enum):
    """
    Internal lifecycle status for an invoice.
    حالات دورة حياة الفاتورة الداخلية
    """
    DRAFT = "draft"           # مسودة — لم تُوقّع بعد
    SIGNED = "signed"         # موقعة رقمياً
    SUBMITTED = "submitted"   # مُرسلة لـ ZATCA
    CLEARED = "cleared"       # مقبولة ومُصدّقة
    REJECTED = "rejected"     # مرفوضة
    CANCELLED = "cancelled"   # ملغاة


# ---------------------------------------------------------------------------
# Merchant / بيانات البائع
# ---------------------------------------------------------------------------

@dataclass
class Merchant:
    """Seller (supplier) information — بيانات البائع"""
    name: str
    vat_number: str
    street: str
    building_number: str
    city: str
    postal_code: str
    district: str

    def __post_init__(self) -> None:
        # VAT number validation / التحقق من الرقم الضريبي
        if len(self.vat_number) != 15:
            raise ValueError("الرقم الضريبي يكون 15 رقم | VAT number must be 15 digits")
        if not self.vat_number.startswith("3"):
            raise ValueError("الرقم الضريبي يبدأ بـ 3 | VAT number must start with 3")
        if not self.vat_number.isdigit():
            raise ValueError("الرقم الضريبي لازم يكون أرقام فقط | VAT number must contain only digits")


# ---------------------------------------------------------------------------
# Invoice Line / بند الفاتورة
# ---------------------------------------------------------------------------

@dataclass
class InvoiceLine:
    """Single line item on an invoice — بند في الفاتورة"""
    name: str
    quantity: Decimal
    unit_price: Decimal
    vat_category: VatCategory = VatCategory.STANDARD
    vat_rate: Decimal = Decimal("15.00")

    @property
    def line_net_amount(self) -> Decimal:
        """Net amount = qty × unit price (rounded to 2 dp)"""
        return (self.quantity * self.unit_price).quantize(
            Decimal("0.01"), rounding=ROUND_HALF_UP
        )

    @property
    def line_vat_amount(self) -> Decimal:
        """VAT amount based on category — Zero/Exempt/Out-of-scope = 0"""
        if self.vat_category in (VatCategory.ZERO, VatCategory.EXEMPT, VatCategory.OUT_OF_SCOPE):
            return Decimal("0.00")
        return (self.line_net_amount * self.vat_rate / Decimal("100")).quantize(
            Decimal("0.01"), rounding=ROUND_HALF_UP
        )

    @property
    def line_total_amount(self) -> Decimal:
        """Total = net + VAT"""
        return self.line_net_amount + self.line_vat_amount


# ---------------------------------------------------------------------------
# Cancellation & Error / معلومات الإلغاء والأخطاء
# ---------------------------------------------------------------------------

@dataclass
class CancellationInfo:
    """
    Reason and metadata when an invoice is cancelled.
    معلومات إلغاء الفاتورة
    """
    reason: str
    cancelled_by: str
    cancelled_at: datetime = field(default_factory=datetime.utcnow)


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
# Invoice / الفاتورة
# ---------------------------------------------------------------------------

@dataclass
class Invoice:
    """
    Core invoice model — يدعم الفواتير المبسطة والضريبية وإشعارات الدائن/المدين.
    Supports simplified, standard, credit-note and debit-note workflows.
    """
    merchant: Merchant
    lines: list[InvoiceLine]
    invoice_counter: int
    previous_invoice_hash: str
    invoice_id: str = ""
    uuid_: str = field(default_factory=lambda: str(uuid.uuid4()))
    issue_datetime: datetime = field(default_factory=datetime.utcnow)

    # -- ZATCA v2.1.1 enhancements --
    invoice_type: InvoiceType = InvoiceType.SIMPLIFIED
    status: InvoiceStatus = InvoiceStatus.DRAFT
    cancellation_info: Optional[CancellationInfo] = None
    original_invoice_id: Optional[str] = None  # for credit/debit notes

    def __post_init__(self) -> None:
        if not self.invoice_id:
            self.invoice_id = f"INV-{self.invoice_counter:06d}"
        if not self.lines:
            raise ValueError(
                "الفاتورة لازم يكون فيها بند واحد على الأقل | "
                "Invoice must contain at least one line item"
            )

    # -- Aggregates --

    @property
    def total_net_amount(self) -> Decimal:
        """Sum of all line net amounts"""
        return sum((line.line_net_amount for line in self.lines), Decimal("0.00"))

    @property
    def total_vat_amount(self) -> Decimal:
        """Sum of all line VAT amounts"""
        return sum((line.line_vat_amount for line in self.lines), Decimal("0.00"))

    @property
    def total_with_vat(self) -> Decimal:
        """Grand total including VAT — الإجمالي شامل الضريبة"""
        return self.total_net_amount + self.total_vat_amount

    # -- Helpers --

    def is_simplified(self) -> bool:
        """True if simplified (B2C) invoice"""
        return self.invoice_type == InvoiceType.SIMPLIFIED

    def is_standard(self) -> bool:
        """True if standard (B2B) invoice"""
        return self.invoice_type == InvoiceType.STANDARD

    def is_note(self) -> bool:
        """True if credit or debit note"""
        return self.invoice_type in (InvoiceType.CREDIT_NOTE, InvoiceType.DEBIT_NOTE)

    def can_be_cancelled(self) -> bool:
        """An invoice can be cancelled only if not already cleared/cancelled"""
        return self.status not in (InvoiceStatus.CLEARED, InvoiceStatus.CANCELLED)

    def cancel(self, reason: str, cancelled_by: str) -> None:
        """Cancel the invoice with a reason — إلغاء الفاتورة"""
        if not self.can_be_cancelled():
            raise ValueError(
                f"لا يمكن إلغاء الفاتورة بحالة {self.status.value} | "
                f"Cannot cancel invoice in status {self.status.value}"
            )
        self.status = InvoiceStatus.CANCELLED
        self.cancellation_info = CancellationInfo(
            reason=reason,
            cancelled_by=cancelled_by,
        )


# ---------------------------------------------------------------------------
# Credit Note / إشعار دائن
# ---------------------------------------------------------------------------

@dataclass
class Customer:
    """
    بيانات العميل للفواتير القياسية (B2B) / Customer data for standard invoices
    """
    name: str
    vat_number: str
    street: str
    building_number: str
    city: str
    postal_code: str
    district: str


@dataclass
class CreditNote:
    """
    Credit Note — إشعار دائن (مبالغ مستردة أو خصومات).
    References an original Invoice and reduces the amount owed.
    """
    original_invoice: Invoice          # الفاتورة الأصلية
    lines: list[InvoiceLine]          # بنود الإشعار
    credit_note_counter: int
    credit_note_id: str = ""
    uuid_: str = field(default_factory=lambda: str(uuid.uuid4()))
    issue_datetime: datetime = field(default_factory=datetime.utcnow)
    reason: str = ""                  # سبب إصدار الإشعار

    invoice_type: InvoiceType = InvoiceType.CREDIT_NOTE
    status: InvoiceStatus = InvoiceStatus.DRAFT

    def __post_init__(self) -> None:
        if not self.credit_note_id:
            self.credit_note_id = f"CN-{self.credit_note_counter:06d}"
        if not self.lines:
            raise ValueError(
                "إشعار الدائن لازم يحتوي على بند واحد على الأقل | "
                "Credit note must contain at least one line item"
            )

    @property
    def total_net_amount(self) -> Decimal:
        return sum((line.line_net_amount for line in self.lines), Decimal("0.00"))

    @property
    def total_vat_amount(self) -> Decimal:
        return sum((line.line_vat_amount for line in self.lines), Decimal("0.00"))

    @property
    def total_with_vat(self) -> Decimal:
        return self.total_net_amount + self.total_vat_amount

    @property
    def original_invoice_id(self) -> str:
        """Shortcut to the referenced original invoice ID"""
        return self.original_invoice.invoice_id


# ---------------------------------------------------------------------------
# Debit Note / إشعار مدين
# ---------------------------------------------------------------------------

@dataclass
class DebitNote:
    """
    Debit Note — إشعار مدين (مبالغ إضافية).
    References an original Invoice and increases the amount owed.
    """
    original_invoice: Invoice          # الفاتورة الأصلية
    lines: list[InvoiceLine]          # بنود الإشعار
    debit_note_counter: int
    debit_note_id: str = ""
    uuid_: str = field(default_factory=lambda: str(uuid.uuid4()))
    issue_datetime: datetime = field(default_factory=datetime.utcnow)
    reason: str = ""                  # سبب إصدار الإشعار

    invoice_type: InvoiceType = InvoiceType.DEBIT_NOTE
    status: InvoiceStatus = InvoiceStatus.DRAFT

    def __post_init__(self) -> None:
        if not self.debit_note_id:
            self.debit_note_id = f"DN-{self.debit_note_counter:06d}"
        if not self.lines:
            raise ValueError(
                "إشعار المدين لازم يحتوي على بند واحد على الأقل | "
                "Debit note must contain at least one line item"
            )

    @property
    def total_net_amount(self) -> Decimal:
        return sum((line.line_net_amount for line in self.lines), Decimal("0.00"))

    @property
    def total_vat_amount(self) -> Decimal:
        return sum((line.line_vat_amount for line in self.lines), Decimal("0.00"))

    @property
    def total_with_vat(self) -> Decimal:
        return self.total_net_amount + self.total_vat_amount

    @property
    def original_invoice_id(self) -> str:
        """Shortcut to the referenced original invoice ID"""
        return self.original_invoice.invoice_id
