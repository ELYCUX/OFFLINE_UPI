from __future__ import annotations


class OfflinePayError(Exception):
    """Base domain error."""

    def __init__(self, message: str, code: str = "OFFLINEPAY_ERROR", status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code


class EntityNotFoundError(OfflinePayError):
    def __init__(self, message: str, code: str = "NOT_FOUND"):
        super().__init__(message, code=code, status_code=404)


class CryptoValidationError(OfflinePayError):
    def __init__(self, message: str, code: str = "CRYPTO_INVALID"):
        super().__init__(message, code=code, status_code=400)


class SignatureInvalidError(CryptoValidationError):
    def __init__(self, message: str = "Ed25519 signature verification failed."):
        super().__init__(message, code="SIGNATURE_REJECTED")


class ExpiredRequestError(OfflinePayError):
    def __init__(self, message: str = "Payment request has expired or is outside freshness window."):
        super().__init__(message, code="REQUEST_EXPIRED", status_code=400)


class NonceReusedError(OfflinePayError):
    def __init__(self, message: str = "Nonce has already been consumed."):
        super().__init__(message, code="NONCE_REJECTED", status_code=409)


class ReplayAttackError(OfflinePayError):
    def __init__(self, message: str = "Replayed payment packet detected and rejected."):
        super().__init__(message, code="REPLAY_DETECTED", status_code=409)


class InsufficientBalanceError(OfflinePayError):
    def __init__(self, message: str = "Insufficient account balance."):
        super().__init__(message, code="INSUFFICIENT_BALANCE", status_code=409)


class InvalidPaymentStateError(OfflinePayError):
    def __init__(self, message: str):
        super().__init__(message, code="INVALID_STATE", status_code=400)
