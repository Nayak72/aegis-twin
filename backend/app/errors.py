"""Structured service errors mapped to HTTP responses."""


class ServiceError(Exception):
    def __init__(self, status_code: int, code: str, message: str, details: dict | None = None):
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.details = details or {}


def not_found(what: str) -> ServiceError:
    return ServiceError(404, "not_found", f"{what} not found")


def conflict(code: str, message: str, details: dict | None = None) -> ServiceError:
    return ServiceError(409, code, message, details)


def bad_request(code: str, message: str) -> ServiceError:
    return ServiceError(400, code, message)
