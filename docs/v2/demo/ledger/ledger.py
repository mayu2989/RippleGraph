"""Small original static-analysis demo. RippleGraph never runs this module."""

def available_balance(credits: int, debits: int) -> int:
    return credits - debits


def can_pay(credits: int, debits: int, amount: int) -> bool:
    return available_balance(credits, debits) >= amount


def payment_status(credits: int, debits: int, amount: int) -> str:
    return 'approved' if can_pay(credits, debits, amount) else 'declined'


def account_summary(credits: int, debits: int) -> dict:
    return {'available': available_balance(credits, debits)}


def format_receipt(status: str) -> str:
    return 'Payment: ' + status


def checkout(credits: int, debits: int, amount: int) -> str:
    return format_receipt(payment_status(credits, debits, amount))


def health_message() -> str:
    return 'ok'
