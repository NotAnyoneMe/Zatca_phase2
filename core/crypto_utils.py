"""
ZATCA E-Invoicing Cryptographic Utilities
أدوات التشفير والتوقيع الرقمي للفوترة الإلكترونية

Provides: key generation, CSR building, XML canonicalization,
SHA-256 hashing, ECDSA signing/verification, and X.509 certificate
operations for ZATCA-compliant e-invoicing.
"""

import base64
import hashlib
import logging
from dataclasses import dataclass

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID
from lxml import etree

from core.qr_generator import QrTag6to9Data

logger = logging.getLogger(__name__)

# منحنى ZATCA القياسي / ZATCA standard elliptic curve
ZATCA_CURVE = ec.SECP256K1()


# ────────────────────────────────────────────────
#  مولدات المفاتيح وتحميلها / Key Generation
# ────────────────────────────────────────────────

def generate_private_key() -> ec.EllipticCurvePrivateKey:
    """يولد مفتاح EC خاص جديد بمنحنى SECP256K1 / Generate a new EC private key"""
    return ec.generate_private_key(ZATCA_CURVE)


def serialize_private_key_to_pem(
    private_key: ec.EllipticCurvePrivateKey,
    password: bytes | None = None
) -> bytes:
    """
    يحول المفتاح الخاص إلى صيغة PEM / Serialize private key to PEM format.

    Args:
        private_key: المفتاح الخاص
        password: كلمة سر لتشفير PEM (اختياري)
    """
    encryption = (
        serialization.BestAvailableEncryption(password)
        if password
        else serialization.NoEncryption()
    )
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption
    )


def load_private_key_from_pem(
    pem_data: bytes,
    password: bytes | None = None
) -> ec.EllipticCurvePrivateKey:
    """يحمل مفتاح خاص من PEM / Load private key from PEM bytes"""
    return serialization.load_pem_private_key(pem_data, password=password)


def get_public_key_bytes(private_key: ec.EllipticCurvePrivateKey) -> bytes:
    """
    يستخرج المفتاح العام كنقطة غير مضغوطة X962 / Extract public key as uncompressed X962 point.
    هذه الصيغة مطلوبة لبناء QR tag 8.
    """
    public_key = private_key.public_key()
    return public_key.public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint
    )


# ────────────────────────────────────────────────
#  بناء CSR / CSR Building
# ────────────────────────────────────────────────

@dataclass
class CSRSubjectInfo:
    """
    يطابق قالب CSR الرسمي لـ ZATCA (نفس القالب من توثيق Microsoft/Oracle
    الرسمي لـ onboarding). ملاحظة مهمة عن نسخة سابقة من هذا الملف:
      - organizational_unit هو اسم الفرع (Branch)، مو الرقم الضريبي.
      - الرقم الضريبي (vat_number) يروح فقط داخل SAN كـ UID، مو بالـ subject الأساسي.
      - العنوان يروح كـ registeredAddress بالـ SAN، مو ST (StateOrProvince).
    """
    common_name: str          # CN - معرّف الجهاز/الحل (مثال: EA123456789)
    organizational_unit: str  # OU - اسم الفرع (مثال: "Riyadh Branch")
    organization_name: str    # O  - اسم المنشأة
    vat_number: str           # SAN.UID - الرقم الضريبي (15 رقم، يبدأ بـ 3)
    solution_name: str        # SAN.SN الجزء 1 - اسم الحل/المنتج
    solution_version: str     # SAN.SN الجزء 2 - إصدار الحل
    serial_number: str        # SAN.SN الجزء 3 - رقم تسلسلي فريد للجهاز (UUID مثلاً)
    registered_address: str   # SAN.registeredAddress - عنوان الفرع
    business_category: str    # SAN.businessCategory - النشاط التجاري
    country: str = "SA"
    invoice_type: str = "1100"  # SAN.title


def _der_printable_string(value: str) -> bytes:
    """DER encoding لقيمة PrintableString بسيطة (tag 0x13). يكفينا هنا لأن
    القيمة المطلوبة ("ZATCA-Code-Signing") قصيرة وحروفها ASCII بحتة، فما
    نحتاج تعامل مع أطوال متعددة البايتات."""
    data = value.encode("ascii")
    if len(data) > 127:
        raise ValueError("قيمة طويلة جداً لتشفير DER-length بصيغة بايت واحد")
    return bytes([0x13, len(data)]) + data


def build_csr(
    private_key: ec.EllipticCurvePrivateKey,
    subject: CSRSubjectInfo
) -> bytes:
    """
    يبني CSR (Certificate Signing Request) وفق مواصفات ZATCA.
    Builds a CSR compliant with ZATCA onboarding specifications.
    """
    subject_name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, subject.country),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, subject.organizational_unit),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, subject.organization_name),
        x509.NameAttribute(NameOID.COMMON_NAME, subject.common_name),
    ])

    builder = x509.CertificateSigningRequestBuilder().subject_name(subject_name)

    from cryptography.x509.name import _ASN1Type  # noqa: PLC0415 - narrow, local use

    # SN بصيغة "1-solutionName|2-version|3-serialNumber" - معرّف EGS، مستقل عن CN.
    serial_composite = f"1-{subject.solution_name}|2-{subject.solution_version}|3-{subject.serial_number}"

    alt_name = x509.Name([
        x509.NameAttribute(x509.ObjectIdentifier("2.5.4.5"), serial_composite, _type=_ASN1Type.UTF8String),
        x509.NameAttribute(NameOID.USER_ID, subject.vat_number, _type=_ASN1Type.UTF8String),
        x509.NameAttribute(NameOID.TITLE, subject.invoice_type, _type=_ASN1Type.UTF8String),
        # registeredAddress = OID 2.5.4.26 (مو ST/StateOrProvince)
        x509.NameAttribute(x509.ObjectIdentifier("2.5.4.26"), subject.registered_address, _type=_ASN1Type.UTF8String),
        x509.NameAttribute(NameOID.BUSINESS_CATEGORY, subject.business_category, _type=_ASN1Type.UTF8String),
    ])
    builder = builder.add_extension(
        x509.SubjectAlternativeName([x509.DirectoryName(alt_name)]),
        critical=False,
    )

    # extension إضافي إلزامي منفصل تماماً عن SAN - يخبر ZATCA إن هذا CSR
    # مخصص لتوقيع فواتير (code signing) وليس أي غرض تشفير عام. بدونه
    # الـ API يرجع "Invalid Request" رغم إن كل حقول الـ subject/SAN صحيحة.
    builder = builder.add_extension(
        x509.UnrecognizedExtension(
            x509.ObjectIdentifier("1.3.6.1.4.1.311.20.2"),
            _der_printable_string("ZATCA-Code-Signing"),
        ),
        critical=False,
    )

    csr = builder.sign(private_key, hashes.SHA256())
    return csr.public_bytes(serialization.Encoding.PEM)


def renew_csr_builder(
    private_key: ec.EllipticCurvePrivateKey,
    subject: CSRSubjectInfo
) -> bytes:
    """
    يبني CSR لتجديد الشهادة (Renewal CSR).
    بنفس هيكل CSR الأصلي لكن مع تغييرات طفيفة تدل على التجديد.
    Builds a CSR for certificate renewal (same structure as build_csr
    but marks it as a renewal request).

    في ZATCA، CSR التجديد يُبنى بنفس الطريقة لكن يُرسل إلى
    endpoint /production/renewal بدلاً من /compliance
    """
    # حالياً CSR التجديد له نفس البنية تماماً في ZATCA
    # الفرق يكون فقط في الـ endpoint المُرسل إليه
    logger.info("Building renewal CSR for ZATCA certificate renewal")
    return build_csr(private_key, subject)


def csr_to_base64(csr_pem: bytes) -> str:
    """يحول CSR من PEM إلى Base64 / Convert CSR PEM to Base64 string"""
    return base64.b64encode(csr_pem).decode('ascii')


# ────────────────────────────────────────────────
#  عمليات XML والتجزئة / XML & Hashing
# ────────────────────────────────────────────────

def canonicalize_xml(xml_bytes: bytes) -> bytes:
    """
    يطبق C14N2 canonicalization على XML.
    Applies C14N2 canonicalization - required before hashing.
    """
    tree = etree.fromstring(xml_bytes)
    return etree.tostring(tree, method="c14n2")


def compute_sha256_digest(data: bytes) -> bytes:
    """يحسب تجزئة SHA-256 / Compute SHA-256 digest"""
    return hashlib.sha256(data).digest()


def compute_sha256_base64(data: bytes) -> str:
    """يحسب تجزئة SHA-64 ويُرجعها Base64 / Compute SHA-256 as Base64 string"""
    return base64.b64encode(compute_sha256_digest(data)).decode('ascii')


# قيمة PIH للفاتورة الأولى / PIH seed for the very first invoice
ZATCA_FIRST_INVOICE_PIH_SEED = compute_sha256_base64(b"")


# ────────────────────────────────────────────────
#  التوقيع الرقمي ECDSA / Digital Signing
# ────────────────────────────────────────────────

def sign_document(
    private_key: ec.EllipticCurvePrivateKey,
    canonical_xml: bytes
) -> bytes:
    """
    يوقّع XML canonicalized باستخدام ECDSA-SHA256.
    Signs canonicalized XML using ECDSA with SHA-256.
    """
    return private_key.sign(canonical_xml, ec.ECDSA(hashes.SHA256()))


def verify_signature(
    public_key: ec.EllipticCurvePublicKey,
    canonical_xml: bytes,
    signature: bytes
) -> bool:
    """
    يتحقق من التوقيع الرقمي ECDSA.
    Verifies an ECDSA digital signature.
    """
    try:
        public_key.verify(signature, canonical_xml, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


# ────────────────────────────────────────────────
#  عمليات الشهادات X.509 / X.509 Certificate Operations
# ────────────────────────────────────────────────

def extract_public_key_from_certificate(certificate_b64: str) -> bytes:
    """
    يستخرج المفتاح العام من شهادة X.509 مرمّزة بـ Base64.
    Extracts the public key bytes from a Base64-encoded X.509 certificate.

    المفتاح المُستخرج يُستخدم في QR tag 8 وفي التحقق من التوقيع.
    The extracted key is used for QR tag 8 and signature verification.

    Args:
        certificate_b64: شهادة X.509 مرمّزة بـ Base64 (من CSID)

    Returns:
        المفتاح العام كنقطة X962 غير مضغوطة / Public key as uncompressed X962 point

    Raises:
        ValueError: إذا كانت الشهادة غير صالحة
    """
    try:
        cert_der = base64.b64decode(certificate_b64)
        cert = x509.load_der_x509_certificate(cert_der)
        public_key = cert.public_key()
        if not isinstance(public_key, ec.EllipticCurvePublicKey):
            raise ValueError("المفتاح العام ليس من نوع EC / Public key is not EC type")
        return public_key.public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint
        )
    except Exception as exc:
        raise ValueError(f"فشل استخراج المفتاح العام من الشهادة: {exc}") from exc


def get_public_key_from_certificate(certificate_b64: str) -> ec.EllipticCurvePublicKey:
    """
    يستخرج كائن المفتاح العام من شهادة X.509.
    Extracts the EC public key object from a Base64-encoded X.509 certificate.

    Args:
        certificate_b64: شهادة X.509 مرمّزة بـ Base64

    Returns:
        كائن المفتاح العام EC / EC Public key object
    """
    cert_der = base64.b64decode(certificate_b64)
    cert = x509.load_der_x509_certificate(cert_der)
    public_key = cert.public_key()
    if not isinstance(public_key, ec.EllipticCurvePublicKey):
        raise ValueError("المفتاح العام ليس من نوع EC / Public key is not EC type")
    return public_key


def validate_certificate_format(certificate_b64: str) -> bool:
    """
    يتحقق من أن الشهادة صيغة X.509 صحيحة.
    Validates that the certificate is a proper X.509 certificate.

    Args:
        certificate_b64: شهادة مرمّزة بـ Base64

    Returns:
        True إذا كانت الشهادة صالحة، False خلاف ذلك
    """
    try:
        cert_der = base64.b64decode(certificate_b64)
        cert = x509.load_der_x509_certificate(cert_der)
        # التحقق من أن الشهادة موقّعة وصالحة زمنياً
        # نستخدم _utc للتوافق مع cryptography >= 42
        try:
            not_before = cert.not_valid_before_utc
            not_after = cert.not_valid_after_utc
        except AttributeError:
            not_before = cert.not_valid_before
            not_after = cert.not_valid_after
        if not_before and not_after:
            from datetime import datetime, timezone
            now = datetime.now(timezone.utc)
            if now < not_before or now > not_after:
                logger.warning("الشهادة منتهية الصلاحية أو لم تبدأ بعد / Certificate expired or not yet valid")
                # نرجع True لأن التنسيق صحيح، لكن التحذير يُسجل
        return True
    except Exception as exc:
        logger.warning(f"شهادة غير صالحة: {exc}")
        return False


def get_certificate_signature(certificate_b64: str) -> bytes:
    """
    يستخرج توقيع الشهادة (التوقيع من CA) من شهادة X.509.
    Extracts the certificate signature (signed by CA) from X.509.

    هذا التوقيع يُستخدم في QR tag 9.
    This signature is used for QR tag 9.
    """
    cert_der = base64.b64decode(certificate_b64)
    cert = x509.load_der_x509_certificate(cert_der)
    return cert.signature


# ────────────────────────────────────────────────
#  توقيع الفواتير / Invoice Signing
# ────────────────────────────────────────────────

@dataclass
class SignedInvoiceResult:
    """نتيجة توقيع فاتورة / Result of invoice signing operation"""
    canonical_xml: bytes
    invoice_hash_b64: str
    security_tags: QrTag6to9Data


def sign_invoice(
    unsigned_xml: bytes,
    private_key: ec.EllipticCurvePrivateKey,
    certificate_signature: bytes
) -> SignedInvoiceResult:
    """
    يوقّع فاتورة باستخدام توقيع الشهادة كـ raw bytes.
    Signs an invoice using raw certificate signature bytes.

    هذه الدالة للتوافق مع الإصدارات السابقة.
    For backward compatibility - prefer sign_invoice_with_certificate().
    """
    canonical = canonicalize_xml(unsigned_xml)
    digest = compute_sha256_digest(canonical)
    signature = sign_document(private_key, canonical)
    public_key_bytes = get_public_key_bytes(private_key)

    return SignedInvoiceResult(
        canonical_xml=canonical,
        invoice_hash_b64=base64.b64encode(digest).decode('ascii'),
        security_tags=QrTag6to9Data(
            invoice_hash=digest,
            ecdsa_signature=signature,
            ecdsa_public_key=public_key_bytes,
            certificate_signature=certificate_signature
        ),
    )


def sign_invoice_with_certificate(
    unsigned_xml: bytes,
    private_key: ec.EllipticCurvePrivateKey,
    certificate_b64: str
) -> SignedInvoiceResult:
    """
    يوقّع فاتورة باستخدام شهادة X.509 كاملة (من CSID).
    Signs an invoice using the full X.509 certificate from CSID.

    الفرق عن sign_invoice():
    - هنا نستلم الشهادة كاملة (Base64) بدلاً من توقيعها فقط
    - نستخرج المفتاح العام من الشهادة للتحقق
    - نستخرج توقيع الشهادة (من CA) لـ QR tag 9
    - نتحقق من صلاحية الشهادة

    Args:
        unsigned_xml: XML الفاتورة غير الموقّعة
        private_key: المفتاح الخاص للتوقيع
        certificate_b64: شهادة X.509 مرمّزة بـ Base64 (مستلمة من ZATCA CSID)

    Returns:
        SignedInvoiceResult مع تجزئة الفاتورة والتوقيع وبيانات QR

    Raises:
        ValueError: إذا كانت الشهادة غير صالحة
    """
    # التحقق من صحة الشهادة أولاً
    if not validate_certificate_format(certificate_b64):
        raise ValueError("شهادة X.509 غير صالحة / Invalid X.509 certificate")

    # استخراج المفتاح العام من الشهادة للتحقق
    cert_public_key = get_public_key_from_certificate(certificate_b64)

    # استخراج توقيع الشهادة (موقّع من CA) لـ QR tag 9
    cert_signature = get_certificate_signature(certificate_b64)

    # Canonicalize و hash وتوقيع
    canonical = canonicalize_xml(unsigned_xml)
    digest = compute_sha256_digest(canonical)
    ecdsa_signature = sign_document(private_key, canonical)

    # التحقق من أن التوقيع صالح بالمفتاح العام المستخرج من الشهادة
    if not verify_signature(cert_public_key, canonical, ecdsa_signature):
        raise ValueError("فشل التحقق من التوقيع بالمفتاح العام للشهادة / Signature verification failed with certificate public key")

    # استخراج المفتاح العام من المفتاح الخاص لـ QR tag 8
    public_key_bytes = get_public_key_bytes(private_key)

    logger.info("Invoice signed successfully with X.509 certificate")

    return SignedInvoiceResult(
        canonical_xml=canonical,
        invoice_hash_b64=base64.b64encode(digest).decode('ascii'),
        security_tags=QrTag6to9Data(
            invoice_hash=digest,
            ecdsa_signature=ecdsa_signature,
            ecdsa_public_key=public_key_bytes,
            certificate_signature=cert_signature
        ),
    )
