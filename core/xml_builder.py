"""
ZATCA UBL XML Builder
باني XML لمواصفات UBL الخاصة بـ ZATCA

Builds ZATCA-compliant UBL XML for:
- Simplified invoices (فواتير مبسطة / B2C)
- Standard invoices (فواتير قياسية / B2B)
- Credit notes (إشعارات دائنة)
- Debit notes (إشعارات مدينة)

All with XAdES digital signature placeholder support.
"""

import base64
from decimal import Decimal
from lxml import etree

from core.models import (
    Invoice, InvoiceLine, Merchant, VatCategory, Customer,
    CreditNote, DebitNote, InvoiceType
)


# ────────────────────────────────────────────────
#  نطاقات UBL / UBL Namespaces
# ────────────────────────────────────────────────

NSMAP_INVOICE = {
    None: "urn:oasis:names:specification:ubl:schema:xsd:Invoice-2",
    "cac": "urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2",
    "cbc": "urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2",
    "ext": "urn:oasis:names:specification:ubl:schema:xsd:CommonExtensionComponents-2",
}

NSMAP_CREDIT_NOTE = {
    None: "urn:oasis:names:specification:ubl:schema:xsd:CreditNote-2",
    "cac": "urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2",
    "cbc": "urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2",
    "ext": "urn:oasis:names:specification:ubl:schema:xsd:CommonExtensionComponents-2",
}

# اختصارات العناصر / Element shortcuts
CBC = "{%s}" % NSMAP_INVOICE["cbc"]
CAC = "{%s}" % NSMAP_INVOICE["cac"]
EXT = "{%s}" % NSMAP_INVOICE["ext"]


def _money(value: Decimal) -> str:
    """يُحوّل Decimal إلى نص بصيغة مالية (منزلتين) / Format Decimal as money string"""
    return f"{value:.2f}"


# ────────────────────────────────────────────────
#  UBL Extensions (XAdES placeholder)
# ────────────────────────────────────────────────

def _build_ubl_extensions() -> etree._Element:
    """
    يبني UBLExtensions كعنصر نائب لتوقيع XAdES الرقمي.
    Builds UBLExtensions as a placeholder for XAdES digital signature.

    هذا العنصر مطلوب في XML للإشارة إلى أن الفاتورة سيتم توقيعها
    رقمياً. يتم ملء التوقيع الفعلي لاحقاً بعد بناء XML.
    """
    extensions = etree.Element(f"{EXT}UBLExtensions")
    ext = etree.SubElement(extensions, f"{EXT}UBLExtension")
    ext_content = etree.SubElement(ext, f"{EXT}ExtensionContent")

    # عنصر نائب للتوقيع الرقمي XAdES
    # Placeholder for XAdES signature
    sig_placeholder = etree.SubElement(
        ext_content,
        "{%s}Signature" % "http://www.w3.org/2000/09/xmldsig#",
        nsmap={"dsig": "http://www.w3.org/2000/09/xmldsig#"}
    )
    etree.SubElement(sig_placeholder, "{%s}SignedInfo" % "http://www.w3.org/2000/09/xmldsig#")
    etree.SubElement(sig_placeholder, "{%s}SignatureValue" % "http://www.w3.org/2000/09/xmldsig#")

    return extensions


# ────────────────────────────────────────────────
#  الأطراف / Parties
# ────────────────────────────────────────────────

def _build_supplier_party(merchant: Merchant) -> etree._Element:
    """
    يبني cac:AccountingSupplierParty / Builds supplier party element.
    """
    supplier = etree.Element(f"{CAC}AccountingSupplierParty")
    party = etree.SubElement(supplier, f"{CAC}Party")

    tax_scheme = etree.SubElement(party, f"{CAC}PartyTaxScheme")
    etree.SubElement(tax_scheme, f"{CBC}CompanyID").text = merchant.vat_number
    tax_scheme_ref = etree.SubElement(tax_scheme, f"{CAC}TaxScheme")
    etree.SubElement(tax_scheme_ref, f"{CBC}ID").text = "VAT"

    legal_entity = etree.SubElement(party, f"{CAC}PartyLegalEntity")
    etree.SubElement(legal_entity, f"{CBC}RegistrationName").text = merchant.name

    address = etree.SubElement(party, f"{CAC}PostalAddress")
    etree.SubElement(address, f"{CBC}StreetName").text = merchant.street
    etree.SubElement(address, f"{CBC}BuildingNumber").text = merchant.building_number
    etree.SubElement(address, f"{CBC}CityName").text = merchant.city
    etree.SubElement(address, f"{CBC}PostalZone").text = merchant.postal_code
    etree.SubElement(address, f"{CBC}CitySubdivisionName").text = merchant.district
    country = etree.SubElement(address, f"{CAC}Country")
    etree.SubElement(country, f"{CBC}IdentificationCode").text = "SA"

    return supplier


def _build_minimal_customer_party() -> etree._Element:
    """
    يبني طرف عميل بسيط (0000) للفواتير المبسطة.
    Builds minimal customer party (0000) for simplified invoices.
    """
    customer = etree.Element(f"{CAC}AccountingCustomerParty")
    party = etree.SubElement(customer, f"{CAC}Party")
    party_id = etree.SubElement(party, f"{CAC}PartyIdentification")
    etree.SubElement(party_id, f"{CBC}ID").text = "0000"
    return customer


def _build_full_customer_party(customer: Customer) -> etree._Element:
    """
    يبني طرف عميل كامل للفواتير القياسية (B2B).
    Builds full customer party for standard (B2B) invoices.

    يتضمن: الرقم الضريبي، الاسم، العنوان الكامل
    Includes: VAT number, name, full address
    """
    customer_el = etree.Element(f"{CAC}AccountingCustomerParty")
    party = etree.SubElement(customer_el, f"{CAC}Party")

    # التعريف الضريبي / Tax identification
    party_tax = etree.SubElement(party, f"{CAC}PartyTaxScheme")
    etree.SubElement(party_tax, f"{CBC}CompanyID").text = customer.vat_number
    tax_scheme_ref = etree.SubElement(party_tax, f"{CAC}TaxScheme")
    etree.SubElement(tax_scheme_ref, f"{CBC}ID").text = "VAT"

    # الاسم القانوني / Legal name
    legal_entity = etree.SubElement(party, f"{CAC}PartyLegalEntity")
    etree.SubElement(legal_entity, f"{CBC}RegistrationName").text = customer.name

    # العنوان / Address
    address = etree.SubElement(party, f"{CAC}PostalAddress")
    etree.SubElement(address, f"{CBC}StreetName").text = customer.street
    etree.SubElement(address, f"{CBC}BuildingNumber").text = customer.building_number
    etree.SubElement(address, f"{CBC}CityName").text = customer.city
    etree.SubElement(address, f"{CBC}PostalZone").text = customer.postal_code
    etree.SubElement(address, f"{CBC}CitySubdivisionName").text = customer.district
    country = etree.SubElement(address, f"{CAC}Country")
    etree.SubElement(country, f"{CBC}IdentificationCode").text = "SA"

    return customer_el


# ────────────────────────────────────────────────
#  بنود الفاتورة / Invoice Lines
# ────────────────────────────────────────────────

def _build_invoice_line(line: InvoiceLine, line_index: int) -> etree._Element:
    """
    يبني cac:InvoiceLine لبند فاتورة.
    Builds an InvoiceLine element for an invoice line item.

    IMPORTANT / مهم:
    quantity_el.text = str(line.quantity)  ← الكمية الفعلية
    NOT / ليس: str(line_index)  ← هذا خطأ

    هذا يُبني البند مع الكمية الصحيحة والضريبة والسعر.
    """
    inv_line = etree.Element(f"{CAC}InvoiceLine")
    etree.SubElement(inv_line, f"{CBC}ID").text = str(line_index)

    quantity_el = etree.SubElement(inv_line, f"{CBC}InvoicedQuantity")
    quantity_el.set("unitCode", "PCE")
    # ═══════════════════════════════════════════════════════════
    # CRITICAL FIX / إصلاح خطير:
    # str(line.quantity) = الكمية الفعلية للبند
    # str(line_index)    = رقم البند (كان خطأً جسيماً)
    # ═══════════════════════════════════════════════════════════
    quantity_el.text = str(line.quantity)

    etree.SubElement(inv_line, f"{CBC}LineExtensionAmount").text = _money(line.line_net_amount)

    tax_total = etree.SubElement(inv_line, f"{CAC}TaxTotal")
    etree.SubElement(tax_total, f"{CBC}TaxAmount").text = _money(line.line_vat_amount)
    etree.SubElement(tax_total, f"{CBC}RoundingAmount").text = _money(line.line_total_amount)

    item = etree.SubElement(inv_line, f"{CAC}Item")
    etree.SubElement(item, f"{CBC}Name").text = line.name
    classified_tax = etree.SubElement(item, f"{CAC}ClassifiedTaxCategory")
    etree.SubElement(classified_tax, f"{CBC}ID").text = line.vat_category.value
    etree.SubElement(classified_tax, f"{CBC}Percent").text = _money(line.vat_rate)
    tax_scheme_ref = etree.SubElement(classified_tax, f"{CAC}TaxScheme")
    etree.SubElement(tax_scheme_ref, f"{CBC}ID").text = "VAT"

    # سعر الوحدة / Unit price
    price = etree.SubElement(inv_line, f"{CAC}Price")
    etree.SubElement(price, f"{CBC}PriceAmount").text = _money(line.unit_price)

    return inv_line


def _build_credit_note_line(line: InvoiceLine, line_index: int) -> etree._Element:
    """
    يبني cac:CreditNoteLine لبند إشعار دائن.
    Builds a CreditNoteLine element for a credit note line item.
    """
    cn_line = etree.Element(f"{CAC}CreditNoteLine")
    etree.SubElement(cn_line, f"{CBC}ID").text = str(line_index)

    quantity_el = etree.SubElement(cn_line, f"{CBC}CreditedQuantity")
    quantity_el.set("unitCode", "PCE")
    quantity_el.text = str(line.quantity)

    etree.SubElement(cn_line, f"{CBC}LineExtensionAmount").text = _money(line.line_net_amount)

    tax_total = etree.SubElement(cn_line, f"{CAC}TaxTotal")
    etree.SubElement(tax_total, f"{CBC}TaxAmount").text = _money(line.line_vat_amount)
    etree.SubElement(tax_total, f"{CBC}RoundingAmount").text = _money(line.line_total_amount)

    item = etree.SubElement(cn_line, f"{CAC}Item")
    etree.SubElement(item, f"{CBC}Name").text = line.name
    classified_tax = etree.SubElement(item, f"{CAC}ClassifiedTaxCategory")
    etree.SubElement(classified_tax, f"{CBC}ID").text = line.vat_category.value
    etree.SubElement(classified_tax, f"{CBC}Percent").text = _money(line.vat_rate)
    tax_scheme_ref = etree.SubElement(classified_tax, f"{CAC}TaxScheme")
    etree.SubElement(tax_scheme_ref, f"{CBC}ID").text = "VAT"

    price = etree.SubElement(cn_line, f"{CAC}Price")
    etree.SubElement(price, f"{CBC}PriceAmount").text = _money(line.unit_price)

    return cn_line


def _build_debit_note_line(line: InvoiceLine, line_index: int) -> etree._Element:
    """
    يبني cac:InvoiceLine لبند إشعار مدين (يُستخدم داخل Invoice root).
    Builds an InvoiceLine element for a debit note line item.
    Debit notes use InvoiceLine within an Invoice root with type 383.
    """
    inv_line = etree.Element(f"{CAC}InvoiceLine")
    etree.SubElement(inv_line, f"{CBC}ID").text = str(line_index)

    quantity_el = etree.SubElement(inv_line, f"{CBC}InvoicedQuantity")
    quantity_el.set("unitCode", "PCE")
    quantity_el.text = str(line.quantity)

    etree.SubElement(inv_line, f"{CBC}LineExtensionAmount").text = _money(line.line_net_amount)

    tax_total = etree.SubElement(inv_line, f"{CAC}TaxTotal")
    etree.SubElement(tax_total, f"{CBC}TaxAmount").text = _money(line.line_vat_amount)
    etree.SubElement(tax_total, f"{CBC}RoundingAmount").text = _money(line.line_total_amount)

    item = etree.SubElement(inv_line, f"{CAC}Item")
    etree.SubElement(item, f"{CBC}Name").text = line.name
    classified_tax = etree.SubElement(item, f"{CAC}ClassifiedTaxCategory")
    etree.SubElement(classified_tax, f"{CBC}ID").text = line.vat_category.value
    etree.SubElement(classified_tax, f"{CBC}Percent").text = _money(line.vat_rate)
    tax_scheme_ref = etree.SubElement(classified_tax, f"{CAC}TaxScheme")
    etree.SubElement(tax_scheme_ref, f"{CBC}ID").text = "VAT"

    price = etree.SubElement(inv_line, f"{CAC}Price")
    etree.SubElement(price, f"{CBC}PriceAmount").text = _money(line.unit_price)

    return inv_line


# ────────────────────────────────────────────────
#  الملخصات الضريبية والمالية / Tax & Monetary Totals
# ────────────────────────────────────────────────

def _build_document_tax_total(invoice: Invoice) -> etree._Element:
    """
    يبني cac:TaxTotal على مستوى الفاتورة الكاملة.
    يجمع الضريبة حسب كل فئة ضريبية موجودة بالفاتورة.

    Builds document-level TaxTotal, aggregating taxes per VAT category.
    """
    tax_total = etree.Element(f"{CAC}TaxTotal")
    etree.SubElement(tax_total, f"{CBC}TaxAmount").text = _money(invoice.total_vat_amount)

    # تجميع حسب فئة الضريبة / Group by VAT category
    categories: dict[VatCategory, list[InvoiceLine]] = {}
    for line in invoice.lines:
        categories.setdefault(line.vat_category, []).append(line)

    for category, lines in categories.items():
        net = sum((l.line_net_amount for l in lines), Decimal("0.00"))
        vat = sum((l.line_vat_amount for l in lines), Decimal("0.00"))
        rate = lines[0].vat_rate

        subtotal = etree.SubElement(tax_total, f"{CAC}TaxSubtotal")
        etree.SubElement(subtotal, f"{CBC}TaxableAmount").text = _money(net)
        etree.SubElement(subtotal, f"{CBC}TaxAmount").text = _money(vat)
        tax_category = etree.SubElement(subtotal, f"{CAC}TaxCategory")
        etree.SubElement(tax_category, f"{CBC}ID").text = category.value
        etree.SubElement(tax_category, f"{CBC}Percent").text = _money(rate)
        tax_scheme_ref = etree.SubElement(tax_category, f"{CAC}TaxScheme")
        etree.SubElement(tax_scheme_ref, f"{CBC}ID").text = "VAT"

    return tax_total


def _build_note_tax_total(lines: list[InvoiceLine]) -> etree._Element:
    """
    يبني cac:TaxTotal للإشعارات (دائنة أو مدينة).
    Builds TaxTotal for credit/debit notes.
    """
    total_vat = sum((line.line_vat_amount for line in lines), Decimal("0.00"))
    tax_total = etree.Element(f"{CAC}TaxTotal")
    etree.SubElement(tax_total, f"{CBC}TaxAmount").text = _money(total_vat)

    categories: dict[VatCategory, list[InvoiceLine]] = {}
    for line in lines:
        categories.setdefault(line.vat_category, []).append(line)

    for category, cat_lines in categories.items():
        net = sum((l.line_net_amount for l in cat_lines), Decimal("0.00"))
        vat = sum((l.line_vat_amount for l in cat_lines), Decimal("0.00"))
        rate = cat_lines[0].vat_rate

        subtotal = etree.SubElement(tax_total, f"{CAC}TaxSubtotal")
        etree.SubElement(subtotal, f"{CBC}TaxableAmount").text = _money(net)
        etree.SubElement(subtotal, f"{CBC}TaxAmount").text = _money(vat)
        tax_category = etree.SubElement(subtotal, f"{CAC}TaxCategory")
        etree.SubElement(tax_category, f"{CBC}ID").text = category.value
        etree.SubElement(tax_category, f"{CBC}Percent").text = _money(rate)
        tax_scheme_ref = etree.SubElement(tax_category, f"{CAC}TaxScheme")
        etree.SubElement(tax_scheme_ref, f"{CBC}ID").text = "VAT"

    return tax_total


def _build_legal_monetary_total(total_net: Decimal, total_with_vat: Decimal) -> etree._Element:
    """
    يبني cac:LegalMonetaryTotal - ملخص المبالغ النهائي.
    Builds LegalMonetaryTotal - final monetary summary.
    """
    total = etree.Element(f"{CAC}LegalMonetaryTotal")
    etree.SubElement(total, f"{CBC}LineExtensionAmount").text = _money(total_net)
    etree.SubElement(total, f"{CBC}TaxExclusiveAmount").text = _money(total_net)
    etree.SubElement(total, f"{CBC}TaxInclusiveAmount").text = _money(total_with_vat)
    etree.SubElement(total, f"{CBC}PayableAmount").text = _money(total_with_vat)
    return total


# ────────────────────────────────────────────────
#  المراجع / References
# ────────────────────────────────────────────────

def _build_icv_pih_references(
    invoice_counter: int,
    previous_invoice_hash: str
) -> list[etree._Element]:
    """
    يبني مرجعي ICV و PIH (سلسلة التجزئة).
    Builds ICV and PIH references (hash chain).
    """
    icv_ref = etree.Element(f"{CAC}AdditionalDocumentReference")
    etree.SubElement(icv_ref, f"{CBC}ID").text = "ICV"
    etree.SubElement(icv_ref, f"{CBC}UUID").text = str(invoice_counter)

    pih_ref = etree.Element(f"{CAC}AdditionalDocumentReference")
    etree.SubElement(pih_ref, f"{CBC}ID").text = "PIH"
    attachment = etree.SubElement(pih_ref, f"{CAC}Attachment")
    embedded = etree.SubElement(attachment, f"{CBC}EmbeddedDocumentBinaryObject")
    embedded.set("mimeCode", "text/plain")
    embedded.text = previous_invoice_hash  # هذا أصلاً Base64 جاهز

    return [icv_ref, pih_ref]


def _build_billing_reference(original_invoice_id: str, original_invoice_uuid: str) -> etree._Element:
    """
    يبني cac:BillingReference للإشارات الدائنة/المدينة.
    Builds BillingReference element for credit/debit notes.

    يربط الإشعار بالفاتورة الأصلية.
    Links the note to the original invoice.
    """
    billing_ref = etree.Element(f"{CAC}BillingReference")
    invoice_doc = etree.SubElement(billing_ref, f"{CAC}InvoiceDocumentReference")
    etree.SubElement(invoice_doc, f"{CBC}ID").text = original_invoice_id
    etree.SubElement(invoice_doc, f"{CBC}UUID").text = original_invoice_uuid
    etree.SubElement(invoice_doc, f"{CBC}IssueDate").text = ""  # يُملأ لاحقاً إذا متاح
    return billing_ref


# ────────────────────────────────────────────────
#  بناء XML - الفاتورة المبسطة / Simplified Invoice XML
# ────────────────────────────────────────────────

def build_invoice_xml(invoice: Invoice, previous_invoice_hash: str | None = None) -> bytes:
    """
    الدالة الرئيسية - تبني XML فاتورة مبسطة (B2C).
    Builds simplified (B2C) invoice XML.

    invoice_type_code:
        "388" = فاتورة ضريبية مبسطة

    ProfileID: "reporting:1.0" = فوترة مبسطة
    InvoiceTypeCode name: "0200000" = فاتورة مبسطة
    """
    root = etree.Element(f"{{{NSMAP_INVOICE[None]}}}Invoice", nsmap=NSMAP_INVOICE)

    # UBL Extensions - عنصر نائب للتوقيع الرقمي XAdES
    root.append(_build_ubl_extensions())

    etree.SubElement(root, f"{CBC}ProfileID").text = "reporting:1.0"
    etree.SubElement(root, f"{CBC}ID").text = invoice.invoice_id
    etree.SubElement(root, f"{CBC}UUID").text = invoice.uuid_
    etree.SubElement(root, f"{CBC}IssueDate").text = invoice.issue_datetime.strftime("%Y-%m-%d")
    etree.SubElement(root, f"{CBC}IssueTime").text = invoice.issue_datetime.strftime("%H:%M:%S")

    # 0200000 = فاتورة مبسطة / Simplified invoice
    type_code_el = etree.SubElement(root, f"{CBC}InvoiceTypeCode")
    type_code_el.set("name", "0200000")
    type_code_el.text = str(InvoiceType.SIMPLIFIED.value)

    etree.SubElement(root, f"{CBC}DocumentCurrencyCode").text = "SAR"
    etree.SubElement(root, f"{CBC}TaxCurrencyCode").text = "SAR"

    # مراجع ICV و PIH
    pih = previous_invoice_hash or invoice.previous_invoice_hash
    for ref in _build_icv_pih_references(invoice.invoice_counter, pih):
        root.append(ref)

    root.append(_build_supplier_party(invoice.merchant))
    root.append(_build_minimal_customer_party())
    root.append(_build_document_tax_total(invoice))
    root.append(_build_legal_monetary_total(invoice.total_net_amount, invoice.total_with_vat))

    for i, line in enumerate(invoice.lines, start=1):
        root.append(_build_invoice_line(line, i))

    return etree.tostring(root, pretty_print=True, xml_declaration=True, encoding="UTF-8")


# ────────────────────────────────────────────────
#  بناء XML - الفاتورة القياسية (B2B) / Standard Invoice XML
# ────────────────────────────────────────────────

def build_standard_invoice_xml(invoice: Invoice, customer: Customer, previous_invoice_hash: str | None = None) -> bytes:
    """
    تبني XML فاتورة قياسية (B2B) مع بيانات العميل الكاملة.
    Builds standard (B2B) invoice XML with full customer details.

    الفروقات عن الفاتورة المبسطة:
    - ProfileID = "reporting:1.0" (يمكن أن يكون مختلفاً لـ B2B)
    - InvoiceTypeCode name = "0100000" (فاتورة قياسية)
    - طرف العميل كامل (VAT, اسم، عنوان) بدلاً من "0000"

    Args:
        invoice: بيانات الفاتورة
        customer: بيانات العميل (B2B)
        previous_invoice_hash: تجزئة الفاتورة السابقة (اختياري)

    Returns:
        XML الفاتورة القياسية كـ bytes
    """
    root = etree.Element(f"{{{NSMAP_INVOICE[None]}}}Invoice", nsmap=NSMAP_INVOICE)

    # UBL Extensions
    root.append(_build_ubl_extensions())

    # ProfileID للفواتير القياسية / Standard invoice profile
    etree.SubElement(root, f"{CBC}ProfileID").text = "reporting:1.0"
    etree.SubElement(root, f"{CBC}ID").text = invoice.invoice_id
    etree.SubElement(root, f"{CBC}UUID").text = invoice.uuid_
    etree.SubElement(root, f"{CBC}IssueDate").text = invoice.issue_datetime.strftime("%Y-%m-%d")
    etree.SubElement(root, f"{CBC}IssueTime").text = invoice.issue_datetime.strftime("%H:%M:%S")

    # 0100000 = فاتورة قياسية / Standard (tax) invoice
    type_code_el = etree.SubElement(root, f"{CBC}InvoiceTypeCode")
    type_code_el.set("name", "0100000")
    type_code_el.text = str(InvoiceType.STANDARD.value)  # "389"

    etree.SubElement(root, f"{CBC}DocumentCurrencyCode").text = "SAR"
    etree.SubElement(root, f"{CBC}TaxCurrencyCode").text = "SAR"

    # مراجع ICV و PIH
    pih = previous_invoice_hash or invoice.previous_invoice_hash
    for ref in _build_icv_pih_references(invoice.invoice_counter, pih):
        root.append(ref)

    root.append(_build_supplier_party(invoice.merchant))
    # طرف العميل الكامل للفواتير القياسية
    root.append(_build_full_customer_party(customer))
    root.append(_build_document_tax_total(invoice))
    root.append(_build_legal_monetary_total(invoice.total_net_amount, invoice.total_with_vat))

    for i, line in enumerate(invoice.lines, start=1):
        root.append(_build_invoice_line(line, i))

    return etree.tostring(root, pretty_print=True, xml_declaration=True, encoding="UTF-8")


# ────────────────────────────────────────────────
#  بناء XML - إشعار دائن / Credit Note XML
# ────────────────────────────────────────────────

def build_credit_note_xml(credit_note: CreditNote, previous_invoice_hash: str) -> bytes:
    """
    تبني XML إشعار دائن (Credit Note) وفق UBL.
    Builds UBL CreditNote XML.

    الخصائص الرئيسية:
    - العنصر الجذر: CreditNote (وليس Invoice)
    - InvoiceTypeCode: 381 (Credit Note)
    - يحتوي على BillingReference للإشارة للفاتورة الأصلية
    - يحتوي على InstructionCode لسبب الإشعار الدائن
    - يستخدم CreditedQuantity بدلاً من InvoicedQuantity

    Args:
        credit_note: بيانات الإشعار الدائن
        previous_invoice_hash: تجزئة الفاتورة السابقة (PIH)

    Returns:
        XML الإشعار الدائن كـ bytes
    """
    root = etree.Element(f"{{{NSMAP_CREDIT_NOTE[None]}}}CreditNote", nsmap=NSMAP_CREDIT_NOTE)

    # UBL Extensions
    root.append(_build_ubl_extensions())

    etree.SubElement(root, f"{CBC}ProfileID").text = "reporting:1.0"
    etree.SubElement(root, f"{CBC}ID").text = credit_note.credit_note_id
    etree.SubElement(root, f"{CBC}UUID").text = credit_note.uuid_
    etree.SubElement(root, f"{CBC}IssueDate").text = credit_note.issue_datetime.strftime("%Y-%m-%d")
    etree.SubElement(root, f"{CBC}IssueTime").text = credit_note.issue_datetime.strftime("%H:%M:%S")

    # 381 = إشعار دائن / Credit Note
    type_code_el = etree.SubElement(root, f"{CBC}InvoiceTypeCode")
    type_code_el.set("name", "0200000")
    type_code_el.text = str(InvoiceType.CREDIT_NOTE.value)  # "381"

    # InstructionCode: سبب الإشعار الدائن
    instruction = etree.SubElement(root, f"{CBC}InstructionCode")
    instruction.text = "01"  # كود افتراضي - يمكن تخصيصه
    instruction.set("name", credit_note.reason)

    etree.SubElement(root, f"{CBC}DocumentCurrencyCode").text = "SAR"
    etree.SubElement(root, f"{CBC}TaxCurrencyCode").text = "SAR"

    # مراجع ICV و PIH
    for ref in _build_icv_pih_references(credit_note.credit_note_counter, previous_invoice_hash):
        root.append(ref)

    # BillingReference: الإشارة للفاتورة الأصلية
    orig_inv = credit_note.original_invoice
    root.append(_build_billing_reference(orig_inv.invoice_id, orig_inv.uuid_))

    root.append(_build_supplier_party(orig_inv.merchant))
    root.append(_build_minimal_customer_party())
    root.append(_build_note_tax_total(credit_note.lines))
    root.append(_build_legal_monetary_total(credit_note.total_net_amount, credit_note.total_with_vat))

    for i, line in enumerate(credit_note.lines, start=1):
        root.append(_build_credit_note_line(line, i))

    return etree.tostring(root, pretty_print=True, xml_declaration=True, encoding="UTF-8")


# ────────────────────────────────────────────────
#  بناء XML - إشعار مدين / Debit Note XML
# ────────────────────────────────────────────────

def build_debit_note_xml(debit_note: DebitNote, previous_invoice_hash: str) -> bytes:
    """
    تبني XML إشعار مدين (Debit Note) وفق UBL.
    Builds UBL DebitNote XML.

    الخصائص الرئيسية:
    - العنصر الجذر: Invoice (مع InvoiceTypeCode = 383)
    - InvoiceTypeCode: 383 (Debit Note)
    - يحتوي على BillingReference للإشارة للفاتورة الأصلية
    - يحتوي على InstructionCode لسبب الإشعار المدين
    - يستخدم InvoiceLine عادية داخل Invoice root

    ملاحظة: في UBL 2.1، الإشعار المدين يُستخدم Invoice root مع
    InvoiceTypeCode 383 بدلاً من عنصر منفصل.

    Args:
        debit_note: بيانات الإشعار المدين
        previous_invoice_hash: تجزئة الفاتورة السابقة (PIH)

    Returns:
        XML الإشعار المدين كـ bytes
    """
    root = etree.Element(f"{{{NSMAP_INVOICE[None]}}}Invoice", nsmap=NSMAP_INVOICE)

    # UBL Extensions
    root.append(_build_ubl_extensions())

    etree.SubElement(root, f"{CBC}ProfileID").text = "reporting:1.0"
    etree.SubElement(root, f"{CBC}ID").text = debit_note.debit_note_id
    etree.SubElement(root, f"{CBC}UUID").text = debit_note.uuid_
    etree.SubElement(root, f"{CBC}IssueDate").text = debit_note.issue_datetime.strftime("%Y-%m-%d")
    etree.SubElement(root, f"{CBC}IssueTime").text = debit_note.issue_datetime.strftime("%H:%M:%S")

    # 383 = إشعار مدين / Debit Note
    type_code_el = etree.SubElement(root, f"{CBC}InvoiceTypeCode")
    type_code_el.set("name", "0200000")
    type_code_el.text = str(InvoiceType.DEBIT_NOTE.value)  # "383"

    # InstructionCode: سبب الإشعار المدين
    instruction = etree.SubElement(root, f"{CBC}InstructionCode")
    instruction.text = "01"  # كود افتراضي
    instruction.set("name", debit_note.reason)

    etree.SubElement(root, f"{CBC}DocumentCurrencyCode").text = "SAR"
    etree.SubElement(root, f"{CBC}TaxCurrencyCode").text = "SAR"

    # مراجع ICV و PIH
    for ref in _build_icv_pih_references(debit_note.debit_note_counter, previous_invoice_hash):
        root.append(ref)

    # BillingReference: الإشارة للفاتورة الأصلية
    orig_inv = debit_note.original_invoice
    root.append(_build_billing_reference(orig_inv.invoice_id, orig_inv.uuid_))

    root.append(_build_supplier_party(orig_inv.merchant))
    root.append(_build_minimal_customer_party())
    root.append(_build_note_tax_total(debit_note.lines))
    root.append(_build_legal_monetary_total(debit_note.total_net_amount, debit_note.total_with_vat))

    for i, line in enumerate(debit_note.lines, start=1):
        root.append(_build_debit_note_line(line, i))

    return etree.tostring(root, pretty_print=True, xml_declaration=True, encoding="UTF-8")
