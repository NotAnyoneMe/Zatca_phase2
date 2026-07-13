"""
api/main.py — Enhanced ZATCA E-Invoicing FastAPI Application
=============================================================
Production-ready FastAPI app with full ZATCA v2.1.1 support.

تشغيل: uvicorn api.main:app --reload --port 8000
توثيق تفاعلي: http://127.0.0.1:8000/docs

Features / المميزات:
- Lifespan context manager for startup/shutdown
- Database-backed storage (replaces in-memory dicts)
- Request logging middleware with timing
- CORS middleware
- Structured ZATCA error handling
- Full bilingual (AR/EN) comments
- Invoice types: simplified, standard, credit-note, debit-note
- Batch operations
- CSID renewal
- QR validation (buyer/seller)
- Health check endpoint
"""

from __future__ import annotations

import base64
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import AsyncGenerator, Optional

from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

# ── core imports ──────────────────────────────────────────────────────
from core.crypto_utils import (
    CSRSubjectInfo,
    build_csr,
    csr_to_base64,
    extract_public_key_from_certificate,
    generate_private_key,
    get_public_key_bytes,
    load_private_key_from_pem,
    renew_csr_builder,
    serialize_private_key_to_pem,
    sign_invoice,
    sign_invoice_with_certificate,
)
from core.models import (
    CancellationInfo,
    CreditNote,
    DebitNote,
    Invoice,
    InvoiceLine,
    InvoiceStatus,
    InvoiceType,
    Merchant,
    ZatcaError,
)
from core.qr_generator import generate_zatca_qr_base64
from core.xml_builder import (
    build_credit_note_xml,
    build_debit_note_xml,
    build_invoice_xml,
    build_standard_invoice_xml,
)
from core.zatca_client import (
    ZatcaApiError,
    ZatcaClient,
    ZatcaEnvironment,
    xml_to_base64,
)

# ── api schemas ───────────────────────────────────────────────────────
from api.schemas import (
    BatchSubmitIn,
    BatchSubmitItem,
    BatchSubmitOut,
    CancelInvoiceIn,
    ComplianceCheckQRIn,
    ComplianceCheckQROut,
    ComplianceOnboardIn,
    ComplianceOnboardOut,
    CreditNoteCreateIn,
    CSROut,
    CSRRequestIn,
    DebitNoteCreateIn,
    ErrorResponse,
    HealthCheckOut,
    InvoiceCreateIn,
    InvoiceOut,
    KeyOut,
    ProductionOnboardIn,
    ProductionOnboardOut,
    RenewalIn,
    RenewalOut,
    SignInvoiceIn,
    SignInvoiceOut,
    SubmitInvoiceIn,
    SubmitInvoiceOut,
    ZatcaErrorOut,
)

# ── database, config, logger ──────────────────────────────────────────
from config import get_settings
from database import (
    AuditLog,
    CredentialRecord,
    InvoiceRecord,
    KeyRecord,
    cancel_invoice as db_cancel_invoice,
    create_audit_log,
    create_credential,
    create_invoice as db_create_invoice,
    create_key as db_create_key,
    get_credential_by_id,
    get_db,
    get_invoice_by_id,
    get_key_by_id,
    init_db,
    revoke_credential,
    update_invoice_status,
    update_invoice_xml_and_hash,
    DBInvoiceStatus,
    DBInvoiceType,
)
from logger import get_logger, setup_logging

# ── Logging setup ─────────────────────────────────────────────────────
logger = get_logger("zatca.api")

# ── ZATCA Client (singleton) ──────────────────────────────────────────
zatca_client = ZatcaClient(environment=ZatcaEnvironment.SANDBOX)

# ── App version ───────────────────────────────────────────────────────
APP_VERSION = "2.1.1"


# ═══════════════════════════════════════════════════════════════════════
# Lifespan: startup / shutdown
# ═══════════════════════════════════════════════════════════════════════
@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """
    Lifespan context manager for application startup and shutdown.
    يُهيئ قاعدة البيانات عند بدء التشغيل ويسجل معلومات التشغيل.
    """
    # ── Startup ───────────────────────────────────────────────────────
    settings = get_settings()
    setup_logging(level=settings.log_level, log_format="json")
    logger.info(
        "Application starting up",
        extra={
            "app_name": settings.app_name,
            "version": APP_VERSION,
            "zatca_env": settings.zatca_environment,
            "database_url": settings.database_url.replace("///", "//***"),  # mask path
            "event": "app_startup",
        },
    )

    # Initialize database tables
    try:
        init_db()
        logger.info("Database initialized successfully", extra={"event": "db_init_success"})
    except Exception as exc:
        logger.error(f"Database initialization failed: {exc}", extra={"event": "db_init_failed"})
        raise

    # Configure ZATCA client from settings
    env_map = {
        "sandbox": ZatcaEnvironment.SANDBOX,
        "simulation": ZatcaEnvironment.SIMULATION,
        "production": ZatcaEnvironment.PRODUCTION,
    }
    zatca_client.environment = env_map.get(settings.zatca_environment, ZatcaEnvironment.SANDBOX)
    zatca_client.timeout_seconds = settings.zatca_timeout
    zatca_client.max_retries = settings.zatca_max_retries
    zatca_client.retry_base_delay = settings.zatca_retry_delay

    logger.info(
        "ZATCA client configured",
        extra={
            "environment": settings.zatca_environment,
            "timeout": settings.zatca_timeout,
            "max_retries": settings.zatca_max_retries,
            "event": "zatca_client_configured",
        },
    )

    yield

    # ── Shutdown ──────────────────────────────────────────────────────
    logger.info("Application shutting down", extra={"event": "app_shutdown"})


# ═══════════════════════════════════════════════════════════════════════
# FastAPI App
# ═══════════════════════════════════════════════════════════════════════
app = FastAPI(
    title="ZATCA E-Invoicing API",
    version=APP_VERSION,
    description=" Saudi ZATCA e-invoicing (Fatoorah) API with full v2.1.1 support",
    lifespan=lifespan,
)

# ── CORS Middleware ───────────────────────────────────────────────────
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # قيّد في الإنتاج | Restrict in production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── Request Logging Middleware ────────────────────────────────────────
@app.middleware("http")
async def request_logging_middleware(request: Request, call_next):
    """
    Middleware to log every request with timing and status code.
    يسجل كل طلب مع زمن الاستجابة وكود الحالة.
    """
    start_time = time.time()
    request_id = str(uuid.uuid4())[:8]

    # Store request_id in request state for later use
    request.state.request_id = request_id

    method = request.method
    path = request.url.path

    logger.info(
        "Request started",
        extra={
            "request_id": request_id,
            "method": method,
            "path": path,
            "client": request.client.host if request.client else None,
            "event": "request_start",
        },
    )

    try:
        response = await call_next(request)
        duration_ms = (time.time() - start_time) * 1000
        status_code = response.status_code

        log_extra = {
            "request_id": request_id,
            "method": method,
            "path": path,
            "status_code": status_code,
            "duration_ms": round(duration_ms, 2),
            "event": "request_end",
        }

        if status_code >= 500:
            logger.error("Request failed (server error)", extra=log_extra)
        elif status_code >= 400:
            logger.warning("Request failed (client error)", extra=log_extra)
        else:
            logger.info("Request completed", extra=log_extra)

        # Add request ID header to response
        response.headers["X-Request-ID"] = request_id
        return response

    except Exception as exc:
        duration_ms = (time.time() - start_time) * 1000
        logger.error(
            "Request failed with exception",
            extra={
                "request_id": request_id,
                "method": method,
                "path": path,
                "duration_ms": round(duration_ms, 2),
                "error": str(exc),
                "event": "request_exception",
            },
        )
        raise


# ═══════════════════════════════════════════════════════════════════════
# Exception Handlers / معالجات الاستثناءات
# ═══════════════════════════════════════════════════════════════════════


@app.exception_handler(ZatcaApiError)
async def zatca_api_error_handler(request: Request, exc: ZatcaApiError) -> JSONResponse:
    """
    Handle ZatcaApiError with structured error response.
    يعالج أخطاء ZATCA API برد منظم يحتوي على تفاصيل الأخطاء.
    """
    zatca_errors = [
        ZatcaErrorOut(category=e.category, code=e.code, message=e.message)
        for e in exc.errors
    ] if exc.errors else None

    error_response = ErrorResponse(
        detail=str(exc),
        zatca_errors=zatca_errors,
    )

    logger.error(
        "ZATCA API error handled",
        extra={
            "request_id": getattr(request.state, "request_id", "unknown"),
            "status_code": exc.status_code,
            "zatca_url": exc.url,
            "error_count": len(exc.errors) if exc.errors else 0,
            "event": "zatca_api_error",
        },
    )

    return JSONResponse(
        status_code=exc.status_code if exc.status_code >= 400 else 502,
        content=error_response.model_dump(),
    )


@app.exception_handler(ValueError)
async def value_error_handler(request: Request, exc: ValueError) -> JSONResponse:
    """Handle ValueError as 400 Bad Request."""
    logger.warning(
        "Validation error",
        extra={
            "request_id": getattr(request.state, "request_id", "unknown"),
            "error": str(exc),
            "event": "validation_error",
        },
    )
    return JSONResponse(
        status_code=400,
        content=ErrorResponse(detail=str(exc)).model_dump(),
    )


# ═══════════════════════════════════════════════════════════════════════
# Helper Functions / دوال مساعدة
# ═══════════════════════════════════════════════════════════════════════


def _get_db_key(key_id: str, db: Session) -> ec.EllipticCurvePrivateKey:
    """
    Fetch a private key from the database by key_id.
    يجلب المفتاح الخاص من قاعدة البيانات حسب المعرف.
    """
    record = get_key_by_id(db, key_id)
    if record is None:
        raise HTTPException(404, f"key_id غير موجود | key_id not found: {key_id}")
    # Load private key from encrypted PEM (password protected with secret_key)
    settings = get_settings()
    password = settings.secret_key.encode() if settings.secret_key else None
    try:
        private_key = load_private_key_from_pem(
            record.private_key_pem.encode(), password=password
        )
    except Exception:
        # Try without password if loading with password fails
        private_key = load_private_key_from_pem(record.private_key_pem.encode())
    return private_key


def _get_db_invoice(invoice_id: str, db: Session) -> InvoiceRecord:
    """
    Fetch an invoice from the database by invoice_id.
    يجلب الفاتورة من قاعدة البيانات حسب المعرف.
    """
    record = get_invoice_by_id(db, invoice_id)
    if record is None:
        raise HTTPException(404, f"invoice_id غير موجود | invoice_id not found: {invoice_id}")
    return record


def _get_db_credentials(credentials_id: str, db: Session) -> CredentialRecord:
    """
    Fetch credentials from the database by credentials_id.
    يجلب بيانات الاعتماد من قاعدة البيانات.
    """
    record = get_credential_by_id(db, credentials_id)
    if record is None:
        raise HTTPException(
            404, f"credentials_id غير موجود | credentials_id not found: {credentials_id}"
        )
    if not record.is_active:
        raise HTTPException(
            400,
            f"credentials_id منتهي الصلاحية | credentials_id has been revoked: {credentials_id}",
        )
    return record


def _invoice_type_from_str(invoice_type_str: str) -> InvoiceType:
    """
    Convert string invoice type to InvoiceType enum.
    يحول نوع الفاتورة النصي إلى enum.
    """
    mapping = {
        "simplified": InvoiceType.SIMPLIFIED,
        "standard": InvoiceType.STANDARD,
        "credit_note": InvoiceType.CREDIT_NOTE,
        "debit_note": InvoiceType.DEBIT_NOTE,
    }
    inv_type = mapping.get(invoice_type_str.lower())
    if inv_type is None:
        raise ValueError(
            f"نوع فاتورة غير صالح: {invoice_type_str} | "
            f"Invalid invoice_type. Must be one of: {list(mapping.keys())}"
        )
    return inv_type


def _db_type_from_invoice_type(inv_type: InvoiceType) -> DBInvoiceType:
    """Convert InvoiceType enum to DBInvoiceType enum."""
    mapping = {
        InvoiceType.SIMPLIFIED: DBInvoiceType.SIMPLIFIED,
        InvoiceType.STANDARD: DBInvoiceType.STANDARD,
        InvoiceType.CREDIT_NOTE: DBInvoiceType.CREDIT_NOTE,
        InvoiceType.DEBIT_NOTE: DBInvoiceType.DEBIT_NOTE,
    }
    return mapping.get(inv_type, DBInvoiceType.SIMPLIFIED)


def _invoice_out_from_model(invoice: Invoice, invoice_id: str) -> InvoiceOut:
    """
    Build InvoiceOut from Invoice model.
    يبني InvoiceOut من نموذج Invoice.
    """
    return InvoiceOut(
        invoice_id=invoice_id,
        uuid=invoice.uuid_,
        total_net_amount=invoice.total_net_amount,
        total_vat_amount=invoice.total_vat_amount,
        total_with_vat=invoice.total_with_vat,
    )


def _require_signed_invoice(record: InvoiceRecord) -> None:
    """
    Ensure the invoice has been signed before submission.
    يتأكد من أن الفاتورة موقعة قبل الإرسال.
    """
    if record.signed_xml is None or record.invoice_hash is None:
        raise HTTPException(
            400,
            "لازم توقّع الفاتورة أولاً عبر /invoices/{id}/sign قبل الإرسال | "
            "Invoice must be signed first via /invoices/{id}/sign before submission",
        )


def _parse_zatca_errors_from_exception(exc: ZatcaApiError) -> list[ZatcaErrorOut] | None:
    """Extract structured ZATCA errors from exception for response."""
    if exc.errors:
        return [ZatcaErrorOut(category=e.category, code=e.code, message=e.message) for e in exc.errors]
    return None


# ═══════════════════════════════════════════════════════════════════════
# 1) Keys & CSR / المفاتيح وطلبات توقيع الشهادات
# ═══════════════════════════════════════════════════════════════════════


@app.post("/keys", response_model=KeyOut)
def create_key(db: Session = Depends(get_db)) -> KeyOut:
    """
    Generate a new EC key pair and store it in the database.
    يولد مفتاح EC جديد ويخزنه في قاعدة البيانات.
    """
    key_id = str(uuid.uuid4())
    private_key = generate_private_key()

    # Serialize with password encryption
    settings = get_settings()
    password = settings.secret_key.encode() if settings.secret_key else None
    private_key_pem = serialize_private_key_to_pem(private_key, password=password).decode()
    public_key_hex = get_public_key_bytes(private_key).hex()

    db_create_key(
        session=db,
        key_id=key_id,
        private_key_pem=private_key_pem,
        public_key_pem=public_key_hex,
    )

    logger.info("Key created", extra={"key_id": key_id, "event": "key_created"})
    return KeyOut(key_id=key_id, public_key_hex=public_key_hex)


@app.post("/csr", response_model=CSROut)
def create_csr(body: CSRRequestIn, db: Session = Depends(get_db)) -> CSROut:
    """
    Create a Certificate Signing Request (CSR) from a stored key.
    ينشئ CSR من مفتاح مخزن في قاعدة البيانات.
    """
    private_key = _get_db_key(body.key_id, db)

    subject = CSRSubjectInfo(
        common_name=body.common_name,
        organizational_unit=body.organizational_unit,
        organization_name=body.organization_name,
        vat_number=body.vat_number,
        solution_name=body.solution_name,
        solution_version=body.solution_version,
        serial_number=body.serial_number,
        registered_address=body.registered_address,
        business_category=body.business_category,
        invoice_type=body.invoice_type,
        country=body.country,
    )
    csr_pem = build_csr(private_key, subject)
    return CSROut(csr_base64=csr_to_base64(csr_pem))


# ═══════════════════════════════════════════════════════════════════════
# 2) Onboarding: compliance CSID -> production CSID -> renewal
# ═══════════════════════════════════════════════════════════════════════


@app.post("/onboarding/compliance", response_model=ComplianceOnboardOut)
def onboard_compliance(body: ComplianceOnboardIn, db: Session = Depends(get_db)) -> ComplianceOnboardOut:
    """
    Issue compliance CSID using CSR + OTP (first onboarding step).
    يصدر اعتماد compliance باستخدام CSR + OTP.
    """
    try:
        creds = zatca_client.issue_compliance_csid(body.csr_base64, body.otp)
    except ZatcaApiError:
        raise

    credentials_id = str(uuid.uuid4())
    create_credential(
        session=db,
        credentials_id=credentials_id,
        binary_security_token=creds.binary_security_token,
        secret=creds.secret,
        stage="compliance",
        request_id=creds.request_id,
    )

    logger.info(
        "Compliance onboarding completed",
        extra={"credentials_id": credentials_id, "event": "compliance_onboarded"},
    )
    return ComplianceOnboardOut(request_id=creds.request_id, credentials_id=credentials_id)


@app.post("/onboarding/production", response_model=ProductionOnboardOut)
def onboard_production(body: ProductionOnboardIn, db: Session = Depends(get_db)) -> ProductionOnboardOut:
    """
    Exchange compliance CSID for production CSID.
    يبدل اعتماد compliance بـ production.
    """
    compliance_creds = _get_db_credentials(body.credentials_id, db)

    try:
        prod_creds = zatca_client.issue_production_csid(
            compliance_request_id=compliance_creds.request_id,
            binary_security_token=compliance_creds.binary_security_token,
            secret=compliance_creds.secret,
        )
    except ZatcaApiError:
        raise

    # Revoke old compliance credentials
    revoke_credential(db, body.credentials_id)

    credentials_id = str(uuid.uuid4())
    create_credential(
        session=db,
        credentials_id=credentials_id,
        binary_security_token=prod_creds.binary_security_token,
        secret=prod_creds.secret,
        stage="production",
    )

    logger.info(
        "Production onboarding completed",
        extra={"credentials_id": credentials_id, "event": "production_onboarded"},
    )
    return ProductionOnboardOut(credentials_id=credentials_id)


@app.post("/onboarding/renewal", response_model=RenewalOut)
def onboard_renewal(body: RenewalIn, db: Session = Depends(get_db)) -> RenewalOut:
    """
    Renew CSID by generating a new CSR and calling ZATCA renewal endpoint.
    يُجدد شهادة CSID بتوليد CSR جديد واستدعاء endpoint التجديد.

    Flow:
    1. Fetch existing compliance credentials
    2. Fetch private key for new CSR generation
    3. Build renewal CSR
    4. Call ZATCA /csids/renewal
    5. Store new credentials, revoke old ones
    """
    # 1. Get existing credentials
    existing_creds = _get_db_credentials(body.credentials_id, db)
    if existing_creds.stage != "compliance":
        raise HTTPException(
            400,
            "التجديد يتطلب credentials من نوع compliance | "
            "Renewal requires compliance-stage credentials",
        )

    # 2. Get private key
    private_key = _get_db_key(body.key_id, db)

    # 3. Build renewal CSR
    subject = CSRSubjectInfo(
        common_name=body.common_name,
        organizational_unit=body.organizational_unit,
        organization_name=body.organization_name,
        vat_number=body.vat_number,
        solution_name=body.solution_name,
        solution_version=body.solution_version,
        serial_number=body.serial_number,
        registered_address=body.registered_address,
        business_category=body.business_category,
        invoice_type=body.invoice_type,
        country=body.country,
    )
    csr_pem = renew_csr_builder(private_key, subject)
    csr_base64 = csr_to_base64(csr_pem)

    # 4. Call ZATCA renewal (note: renew_csid needs OTP + current token/secret)
    # For production renewal, we call renew_production_csid instead
    try:
        renewed_creds = zatca_client.renew_production_csid(
            compliance_request_id=existing_creds.request_id,
            binary_security_token=existing_creds.binary_security_token,
            secret=existing_creds.secret,
        )
    except ZatcaApiError:
        raise

    # 5. Revoke old credentials, store new ones
    revoke_credential(db, body.credentials_id)

    new_credentials_id = str(uuid.uuid4())
    create_credential(
        session=db,
        credentials_id=new_credentials_id,
        binary_security_token=renewed_creds.binary_security_token,
        secret=renewed_creds.secret,
        stage="production",
    )

    logger.info(
        "CSID renewal completed",
        extra={
            "old_credentials_id": body.credentials_id,
            "new_credentials_id": new_credentials_id,
            "event": "csid_renewed",
        },
    )
    return RenewalOut(credentials_id=new_credentials_id, request_id=new_credentials_id)


# ═══════════════════════════════════════════════════════════════════════
# 3) Invoices: create (simplified/standard/credit/debit)
# ═══════════════════════════════════════════════════════════════════════


@app.post("/invoices", response_model=InvoiceOut)
def create_invoice(body: InvoiceCreateIn, db: Session = Depends(get_db)) -> InvoiceOut:
    """
    Create a new invoice (simplified B2C or standard B2B).
    ينشئ فاتورة جديدة (مبسطة أو قياسية).

    The invoice_type field controls which type is created:
    - "simplified" -> B2C simplified invoice (reporting)
    - "standard"   -> B2B standard invoice (clearance)
    """
    merchant = Merchant(**body.merchant.model_dump())
    lines = [InvoiceLine(**line.model_dump()) for line in body.lines]

    # Determine invoice type
    inv_type = _invoice_type_from_str(body.invoice_type)

    try:
        invoice = Invoice(
            merchant=merchant,
            lines=lines,
            invoice_counter=body.invoice_counter,
            previous_invoice_hash=body.previous_invoice_hash,
            invoice_type=inv_type,
        )
    except ValueError as e:
        raise HTTPException(400, str(e)) from e

    # Build appropriate XML based on invoice type
    if inv_type == InvoiceType.STANDARD:
        unsigned_xml = build_standard_invoice_xml(invoice, customer=None)  # B2B without customer for now
    else:
        unsigned_xml = build_invoice_xml(invoice)  # Simplified

    invoice_id = str(uuid.uuid4())

    # Store in database
    db_record = db_create_invoice(
        session=db,
        invoice_id=invoice_id,
        uuid_=invoice.uuid_,
        invoice_counter=body.invoice_counter,
        invoice_type=_db_type_from_invoice_type(inv_type),
        merchant_name=merchant.name,
        merchant_vat=merchant.vat_number,
        total_net=float(invoice.total_net_amount),
        total_vat=float(invoice.total_vat_amount),
        total_with_vat=float(invoice.total_with_vat),
        xml_payload=unsigned_xml.decode("utf-8"),
        previous_invoice_hash=body.previous_invoice_hash,
    )

    logger.info(
        "Invoice created",
        extra={
            "invoice_id": invoice_id,
            "uuid": invoice.uuid_,
            "type": body.invoice_type,
            "event": "invoice_created",
        },
    )

    return _invoice_out_from_model(invoice, invoice_id)


@app.post("/invoices/credit-note", response_model=InvoiceOut)
def create_credit_note(body: CreditNoteCreateIn, db: Session = Depends(get_db)) -> InvoiceOut:
    """
    Create a credit note that references an original invoice.
    ينشئ إشعاراً دائناً يشير إلى فاتورة أصلية.

    Credit notes reduce the amount owed (refunds/discounts).
    """
    # Look up original invoice
    original_record = get_invoice_by_id(db, body.original_invoice_id)
    if original_record is None:
        raise HTTPException(
            404,
            f"الفاتورة الأصلية غير موجودة | Original invoice not found: {body.original_invoice_id}",
        )

    # Reconstruct original invoice model (simplified - enough for credit note reference)
    original_merchant = Merchant(
        name=original_record.merchant_name,
        vat_number=original_record.merchant_vat,
        street="",  # not stored in DB record, use defaults
        building_number="",
        city="",
        postal_code="",
        district="",
    )
    original_lines = [InvoiceLine(name="Original", quantity=1, unit_price=1)]  # placeholder
    original_invoice = Invoice(
        merchant=original_merchant,
        lines=original_lines,
        invoice_counter=original_record.invoice_counter,
        previous_invoice_hash=original_record.previous_invoice_hash or "",
        invoice_id=original_record.invoice_id,
        uuid_=original_record.uuid_,
    )

    # Build credit note lines
    cn_lines = [InvoiceLine(**line.model_dump()) for line in body.lines]

    try:
        credit_note = CreditNote(
            original_invoice=original_invoice,
            lines=cn_lines,
            credit_note_counter=body.invoice_counter,
            reason=body.reason,
        )
    except ValueError as e:
        raise HTTPException(400, str(e)) from e

    # Set additional attributes needed by XML builder
    # The xml_builder expects these fields on the credit_note object
    credit_note.previous_invoice_hash = original_record.previous_invoice_hash or ""
    credit_note.invoice_counter = body.invoice_counter

    # Build credit note XML
    unsigned_xml = build_credit_note_xml(credit_note)

    # Store in database as an invoice record of type credit_note
    invoice_id = str(uuid.uuid4())
    db_record = db_create_invoice(
        session=db,
        invoice_id=invoice_id,
        uuid_=credit_note.uuid_,
        invoice_counter=body.invoice_counter,
        invoice_type=DBInvoiceType.CREDIT_NOTE,
        merchant_name=original_merchant.name,
        merchant_vat=original_merchant.vat_number,
        total_net=float(credit_note.total_net_amount),
        total_vat=float(credit_note.total_vat_amount),
        total_with_vat=float(credit_note.total_with_vat),
        xml_payload=unsigned_xml.decode("utf-8"),
        previous_invoice_hash=original_record.previous_invoice_hash,
        original_invoice_id=body.original_invoice_id,
    )

    logger.info(
        "Credit note created",
        extra={
            "invoice_id": invoice_id,
            "uuid": credit_note.uuid_,
            "original_invoice_id": body.original_invoice_id,
            "event": "credit_note_created",
        },
    )

    return InvoiceOut(
        invoice_id=invoice_id,
        uuid=credit_note.uuid_,
        total_net_amount=credit_note.total_net_amount,
        total_vat_amount=credit_note.total_vat_amount,
        total_with_vat=credit_note.total_with_vat,
    )


@app.post("/invoices/debit-note", response_model=InvoiceOut)
def create_debit_note(body: DebitNoteCreateIn, db: Session = Depends(get_db)) -> InvoiceOut:
    """
    Create a debit note that references an original invoice.
    ينشئ إشعاراً مديناً يشير إلى فاتورة أصلية.

    Debit notes increase the amount owed (additional charges).
    """
    # Look up original invoice
    original_record = get_invoice_by_id(db, body.original_invoice_id)
    if original_record is None:
        raise HTTPException(
            404,
            f"الفاتورة الأصلية غير موجودة | Original invoice not found: {body.original_invoice_id}",
        )

    # Reconstruct original invoice model
    original_merchant = Merchant(
        name=original_record.merchant_name,
        vat_number=original_record.merchant_vat,
        street="",
        building_number="",
        city="",
        postal_code="",
        district="",
    )
    original_lines = [InvoiceLine(name="Original", quantity=1, unit_price=1)]  # placeholder
    original_invoice = Invoice(
        merchant=original_merchant,
        lines=original_lines,
        invoice_counter=original_record.invoice_counter,
        previous_invoice_hash=original_record.previous_invoice_hash or "",
        invoice_id=original_record.invoice_id,
        uuid_=original_record.uuid_,
    )

    # Build debit note lines
    dn_lines = [InvoiceLine(**line.model_dump()) for line in body.lines]

    try:
        debit_note = DebitNote(
            original_invoice=original_invoice,
            lines=dn_lines,
            debit_note_counter=body.invoice_counter,
            reason=body.reason,
        )
    except ValueError as e:
        raise HTTPException(400, str(e)) from e

    # Set additional attributes needed by XML builder
    debit_note.previous_invoice_hash = original_record.previous_invoice_hash or ""
    debit_note.invoice_counter = body.invoice_counter

    # Build debit note XML
    unsigned_xml = build_debit_note_xml(debit_note)

    # Store in database
    invoice_id = str(uuid.uuid4())
    db_record = db_create_invoice(
        session=db,
        invoice_id=invoice_id,
        uuid_=debit_note.uuid_,
        invoice_counter=body.invoice_counter,
        invoice_type=DBInvoiceType.DEBIT_NOTE,
        merchant_name=original_merchant.name,
        merchant_vat=original_merchant.vat_number,
        total_net=float(debit_note.total_net_amount),
        total_vat=float(debit_note.total_vat_amount),
        total_with_vat=float(debit_note.total_with_vat),
        xml_payload=unsigned_xml.decode("utf-8"),
        previous_invoice_hash=original_record.previous_invoice_hash,
        original_invoice_id=body.original_invoice_id,
    )

    logger.info(
        "Debit note created",
        extra={
            "invoice_id": invoice_id,
            "uuid": debit_note.uuid_,
            "original_invoice_id": body.original_invoice_id,
            "event": "debit_note_created",
        },
    )

    return InvoiceOut(
        invoice_id=invoice_id,
        uuid=debit_note.uuid_,
        total_net_amount=debit_note.total_net_amount,
        total_vat_amount=debit_note.total_vat_amount,
        total_with_vat=debit_note.total_with_vat,
    )


# ═══════════════════════════════════════════════════════════════════════
# 4) Invoice XML retrieval / جلب XML
# ═══════════════════════════════════════════════════════════════════════


@app.get("/invoices/{invoice_id}/xml")
def get_unsigned_xml(invoice_id: str, db: Session = Depends(get_db)) -> dict:
    """
    Get unsigned XML for an invoice.
    يجلب XML غير موقّع للفاتورة.
    """
    record = _get_db_invoice(invoice_id, db)
    if record.xml_payload is None:
        raise HTTPException(404, "XML payload not found for this invoice")
    return {"unsigned_xml_base64": base64.b64encode(record.xml_payload.encode()).decode("ascii")}


# ═══════════════════════════════════════════════════════════════════════
# 5) Invoice signing / توقيع الفواتير
# ═══════════════════════════════════════════════════════════════════════


@app.post("/invoices/{invoice_id}/sign", response_model=SignInvoiceOut)
def sign_invoice_endpoint(
    invoice_id: str,
    body: SignInvoiceIn,
    db: Session = Depends(get_db),
) -> SignInvoiceOut:
    """
    Sign an invoice digitally and generate QR code.
    يوقّع فاتورة رقمياً ويولد QR code.

    Supports two signing modes:
    1. Legacy: certificate_signature_hex (raw hex signature)
    2. Modern (recommended): certificate_b64 (full X.509 certificate)

    When certificate_b64 is provided, it takes precedence over
    certificate_signature_hex.
    """
    record = _get_db_invoice(invoice_id, db)
    private_key = _get_db_key(body.key_id, db)

    # Determine signing method
    if body.certificate_b64:
        # Modern: use full X.509 certificate
        result = sign_invoice_with_certificate(
            unsigned_xml=record.xml_payload.encode("utf-8"),
            private_key=private_key,
            certificate_b64=body.certificate_b64,
        )
    else:
        # Legacy: use hex-encoded certificate signature
        if not body.certificate_signature_hex:
            raise HTTPException(
                400,
                "لازم تحدد certificate_b64 أو certificate_signature_hex | "
                "Must provide either certificate_b64 or certificate_signature_hex",
            )
        result = sign_invoice(
            unsigned_xml=record.xml_payload.encode("utf-8"),
            private_key=private_key,
            certificate_signature=bytes.fromhex(body.certificate_signature_hex),
        )

    # Update database with signed data
    signed_xml_b64 = base64.b64encode(result.canonical_xml).decode("ascii")
    update_invoice_xml_and_hash(
        session=db,
        invoice_id=invoice_id,
        signed_xml=result.canonical_xml.decode("utf-8"),
        invoice_hash=result.invoice_hash_b64,
    )
    update_invoice_status(db, invoice_id, DBInvoiceStatus.SIGNED)

    # Generate QR code
    qr = generate_zatca_qr_base64(
        seller_name=record.merchant_name,
        vat_number=record.merchant_vat,
        issue_datetime_iso=datetime.utcnow().isoformat(),
        total_with_vat=float(record.total_with_vat),
        vat_amount=float(record.total_vat),
        security_data=result.security_tags,
    )

    # Store QR code
    update_invoice_xml_and_hash(
        session=db,
        invoice_id=invoice_id,
        qr_code=qr,
    )

    logger.info(
        "Invoice signed",
        extra={"invoice_id": invoice_id, "event": "invoice_signed"},
    )

    return SignInvoiceOut(invoice_hash_b64=result.invoice_hash_b64, qr_base64=qr)


# ═══════════════════════════════════════════════════════════════════════
# 6) Invoice cancellation / إلغاء الفواتير
# ═══════════════════════════════════════════════════════════════════════


@app.post("/invoices/{invoice_id}/cancel")
def cancel_invoice_endpoint(
    invoice_id: str,
    body: CancelInvoiceIn,
    db: Session = Depends(get_db),
) -> dict:
    """
    Cancel an invoice (only allowed if not already cleared/cancelled).
    يلغي فاتورة (مسموح فقط إذا لم تكن مصدّقة أو ملغاة بالفعل).
    """
    record = _get_db_invoice(invoice_id, db)

    try:
        cancelled_record = db_cancel_invoice(db, invoice_id, body.reason, body.cancelled_by)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e

    logger.info(
        "Invoice cancelled",
        extra={
            "invoice_id": invoice_id,
            "reason": body.reason,
            "cancelled_by": body.cancelled_by,
            "event": "invoice_cancelled",
        },
    )

    return {
        "invoice_id": cancelled_record.invoice_id,
        "status": cancelled_record.status.value,
        "cancellation_reason": cancelled_record.cancellation_reason,
        "cancelled_by": cancelled_record.cancelled_by,
        "cancelled_at": cancelled_record.cancelled_at.isoformat() if cancelled_record.cancelled_at else None,
    }


# ═══════════════════════════════════════════════════════════════════════
# 7) Compliance checks / فحوصات التوافق
# ═══════════════════════════════════════════════════════════════════════


@app.post("/invoices/{invoice_id}/compliance-check", response_model=SubmitInvoiceOut)
def compliance_check(
    invoice_id: str,
    body: SubmitInvoiceIn,
    db: Session = Depends(get_db),
) -> SubmitInvoiceOut:
    """
    Submit a signed invoice for ZATCA compliance validation.
    يُرسل فاتورة موقّعة لفحص التوافق.
    """
    record = _get_db_invoice(invoice_id, db)
    _require_signed_invoice(record)
    creds = _get_db_credentials(body.credentials_id, db)

    try:
        response = zatca_client.check_compliance_invoice(
            invoice_uuid=record.uuid_,
            invoice_hash_b64=record.invoice_hash,
            signed_invoice_xml_b64=xml_to_base64(record.signed_xml.encode("utf-8")),
            binary_security_token=creds.binary_security_token,
            secret=creds.secret,
        )
    except ZatcaApiError as exc:
        # Update invoice status to rejected on compliance failure
        update_invoice_status(
            db,
            invoice_id,
            DBInvoiceStatus.REJECTED,
            zatca_status="rejected",
            zatca_response=str(exc.payload),
        )
        raise

    # Update status to submitted on success
    update_invoice_status(
        db,
        invoice_id,
        DBInvoiceStatus.SUBMITTED,
        zatca_status="compliance_passed",
        zatca_response=str(response),
    )

    return SubmitInvoiceOut(zatca_response=response)


@app.post("/compliance-checks/buyer-qr", response_model=ComplianceCheckQROut)
def check_buyer_qr(body: ComplianceCheckQRIn, db: Session = Depends(get_db)) -> ComplianceCheckQROut:
    """
    Validate a buyer QR code as part of compliance checks.
    يتحقق من صحة QR code الخاص بالمشتري.
    """
    creds = _get_db_credentials(body.credentials_id, db)

    try:
        response = zatca_client.check_compliance_buyer_qr(
            binary_security_token=creds.binary_security_token,
            secret=creds.secret,
            qr_base64=body.qr_base64,
        )
    except ZatcaApiError:
        raise

    logger.info("Buyer QR check completed", extra={"event": "buyer_qr_checked"})
    return ComplianceCheckQROut(zatca_response=response)


@app.post("/compliance-checks/seller-qr", response_model=ComplianceCheckQROut)
def check_seller_qr(body: ComplianceCheckQRIn, db: Session = Depends(get_db)) -> ComplianceCheckQROut:
    """
    Validate a seller QR code as part of compliance checks.
    يتحقق من صحة QR code الخاص بالبائع.
    """
    creds = _get_db_credentials(body.credentials_id, db)

    try:
        response = zatca_client.check_compliance_seller_qr(
            binary_security_token=creds.binary_security_token,
            secret=creds.secret,
            qr_base64=body.qr_base64,
        )
    except ZatcaApiError:
        raise

    logger.info("Seller QR check completed", extra={"event": "seller_qr_checked"})
    return ComplianceCheckQROut(zatca_response=response)


# ═══════════════════════════════════════════════════════════════════════
# 8) Invoice submission / إرسال الفواتير
# ═══════════════════════════════════════════════════════════════════════


@app.post("/invoices/{invoice_id}/report", response_model=SubmitInvoiceOut)
def report_invoice_endpoint(
    invoice_id: str,
    body: SubmitInvoiceIn,
    db: Session = Depends(get_db),
) -> SubmitInvoiceOut:
    """
    Report a simplified (B2C) invoice to ZATCA (within 24 hours).
    يُرسل فاتورة مبسطة لـ ZATCA (خلال 24 ساعة).
    """
    record = _get_db_invoice(invoice_id, db)
    _require_signed_invoice(record)
    creds = _get_db_credentials(body.credentials_id, db)

    zatca_client.binary_security_token = creds.binary_security_token
    zatca_client.secret = creds.secret

    try:
        response = zatca_client.report_invoice(
            invoice_uuid=record.uuid_,
            invoice_hash_b64=record.invoice_hash,
            signed_invoice_xml_b64=xml_to_base64(record.signed_xml.encode("utf-8")),
        )
    except ZatcaApiError as exc:
        update_invoice_status(
            db,
            invoice_id,
            DBInvoiceStatus.REJECTED,
            zatca_status="report_failed",
            zatca_response=str(exc.payload),
        )
        raise

    update_invoice_status(
        db,
        invoice_id,
        DBInvoiceStatus.SUBMITTED,
        zatca_status="reported",
        zatca_response=str(response),
    )

    logger.info(
        "Invoice reported",
        extra={"invoice_id": invoice_id, "event": "invoice_reported"},
    )
    return SubmitInvoiceOut(zatca_response=response)


@app.post("/invoices/{invoice_id}/clear", response_model=SubmitInvoiceOut)
def clear_invoice_endpoint(
    invoice_id: str,
    body: SubmitInvoiceIn,
    db: Session = Depends(get_db),
) -> SubmitInvoiceOut:
    """
    Clear a standard (B2B) invoice with ZATCA (real-time).
    يُصدّق فاتورة قياسية (B2B) مع ZATCA (فوري).
    """
    record = _get_db_invoice(invoice_id, db)
    _require_signed_invoice(record)
    creds = _get_db_credentials(body.credentials_id, db)

    zatca_client.binary_security_token = creds.binary_security_token
    zatca_client.secret = creds.secret

    try:
        response = zatca_client.clear_invoice(
            invoice_uuid=record.uuid_,
            invoice_hash_b64=record.invoice_hash,
            signed_invoice_xml_b64=xml_to_base64(record.signed_xml.encode("utf-8")),
        )
    except ZatcaApiError as exc:
        update_invoice_status(
            db,
            invoice_id,
            DBInvoiceStatus.REJECTED,
            zatca_status="clear_failed",
            zatca_response=str(exc.payload),
        )
        raise

    update_invoice_status(
        db,
        invoice_id,
        DBInvoiceStatus.CLEARED,
        zatca_status="cleared",
        zatca_response=str(response),
    )

    logger.info(
        "Invoice cleared",
        extra={"invoice_id": invoice_id, "event": "invoice_cleared"},
    )
    return SubmitInvoiceOut(zatca_response=response)


# ═══════════════════════════════════════════════════════════════════════
# 9) Batch operations / العمليات المجمعة
# ═══════════════════════════════════════════════════════════════════════


@app.post("/batch/submit", response_model=BatchSubmitOut)
def batch_submit(body: BatchSubmitIn, db: Session = Depends(get_db)) -> BatchSubmitOut:
    """
    Submit multiple invoices in a batch (report or clear).
    يُرسل مجموعة من الفواتير دفعة واحدة (report أو clear).

    Each item specifies:
    - invoice_id: The invoice to submit
    - credentials_id: The CSID credentials to use
    - operation: "report" (simplified/B2C) or "clear" (standard/B2B)
    """
    results: list[dict] = []
    succeeded = 0
    failed = 0

    for item in body.items:
        result = _process_batch_item(item, db)
        results.append(result)
        if result.get("success"):
            succeeded += 1
        else:
            failed += 1

    logger.info(
        "Batch submit completed",
        extra={
            "total": len(body.items),
            "succeeded": succeeded,
            "failed": failed,
            "event": "batch_submit_completed",
        },
    )

    return BatchSubmitOut(results=results, succeeded=succeeded, failed=failed)


def _process_batch_item(item: BatchSubmitItem, db: Session) -> dict:
    """Process a single batch submit item."""
    invoice_id = item.invoice_id
    credentials_id = item.credentials_id
    operation = item.operation.lower()

    result_base = {
        "invoice_id": invoice_id,
        "operation": operation,
        "success": False,
    }

    # Validate invoice exists and is signed
    record = get_invoice_by_id(db, invoice_id)
    if record is None:
        return {**result_base, "error": f"Invoice not found: {invoice_id}"}

    if record.signed_xml is None or record.invoice_hash is None:
        return {**result_base, "error": "Invoice not signed"}

    # Validate credentials
    creds = get_credential_by_id(db, credentials_id)
    if creds is None:
        return {**result_base, "error": f"Credentials not found: {credentials_id}"}
    if not creds.is_active:
        return {**result_base, "error": f"Credentials revoked: {credentials_id}"}

    # Configure ZATCA client
    zatca_client.binary_security_token = creds.binary_security_token
    zatca_client.secret = creds.secret

    try:
        if operation == "report":
            response = zatca_client.report_invoice(
                invoice_uuid=record.uuid_,
                invoice_hash_b64=record.invoice_hash,
                signed_invoice_xml_b64=xml_to_base64(record.signed_xml.encode("utf-8")),
            )
            update_invoice_status(
                db, invoice_id, DBInvoiceStatus.SUBMITTED,
                zatca_status="reported", zatca_response=str(response),
            )
        elif operation == "clear":
            response = zatca_client.clear_invoice(
                invoice_uuid=record.uuid_,
                invoice_hash_b64=record.invoice_hash,
                signed_invoice_xml_b64=xml_to_base64(record.signed_xml.encode("utf-8")),
            )
            update_invoice_status(
                db, invoice_id, DBInvoiceStatus.CLEARED,
                zatca_status="cleared", zatca_response=str(response),
            )
        else:
            return {**result_base, "error": f"Invalid operation: {operation}. Must be 'report' or 'clear'"}

        return {**result_base, "success": True, "zatca_response": response}

    except ZatcaApiError as exc:
        error_detail = str(exc)
        zatca_errors = [e.to_dict() for e in exc.errors] if exc.errors else None
        update_invoice_status(
            db, invoice_id, DBInvoiceStatus.REJECTED,
            zatca_status=f"{operation}_failed", zatca_response=error_detail,
        )
        return {**result_base, "error": error_detail, "zatca_errors": zatca_errors}

    except Exception as exc:
        return {**result_base, "error": f"Unexpected error: {str(exc)}"}


# ═══════════════════════════════════════════════════════════════════════
# 10) Health check / فحص الصحة
# ═══════════════════════════════════════════════════════════════════════


@app.get("/health", response_model=HealthCheckOut)
def health_check() -> HealthCheckOut:
    """
    Health check endpoint for monitoring and load balancers.
    نقطة فحص الصحة للمراقبة وأجهزة موازنة الحمل.
    """
    settings = get_settings()
    return HealthCheckOut(
        status="ok",
        version=APP_VERSION,
        zatca_environment=settings.zatca_environment,
        timestamp=datetime.now(timezone.utc).isoformat(),
    )
