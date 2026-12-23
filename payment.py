"""
Ödeme sağlayıcı katmanı (Demo Ödeme Sağlayıcısı).

İleride gerçek ödeme kuruluşu (iyzico, PayTR, Stripe vb.) entegre
edilmek istendiğinde PaymentProvider arayüzünü uygulayan yeni bir sınıf
eklenerek mevcut sipariş akışı bozulmadan geçiş yapılabilir.
"""

from dataclasses import dataclass
from decimal import Decimal
import re
import uuid


@dataclass
class PaymentResult:
    success: bool
    record_payment: bool
    payment_method_label: str
    initial_order_status: str
    transaction_ref: str
    message: str


class DemoPaymentProvider:
    """Test ve geliştirme amaçlı demo ödeme işlemcisi. Gerçek tahsilat yapmaz."""

    SUPPORTED_METHODS = {
        "kredi_karti_demo",
        "havale_demo",
        "kapida_odeme_demo",
        "Demo Ödeme (Test)",
    }

    @staticmethod
    def _clean_digits(value: str) -> str:
        return re.sub(r"\D", "", value or "")

    @staticmethod
    def _validate_expiry(expiry: str) -> bool:
        match = re.match(r"^(0[1-9]|1[0-2])\s*/\s*(\d{2})$", (expiry or "").strip())
        return bool(match)

    def process(self, method: str, amount: Decimal, form_data: dict) -> PaymentResult:
        if amount <= 0:
            raise ValueError("Ödeme tutarı sıfırdan büyük olmalıdır.")

        if method not in self.SUPPORTED_METHODS:
            raise ValueError("Geçersiz ödeme yöntemi seçildi.")

        tx_ref = f"DEMO-{uuid.uuid4().hex[:10].upper()}"

        if method == "kredi_karti_demo":
            kart_sahibi = (form_data.get("kart_sahibi") or "").strip()
            kart_no = self._clean_digits(form_data.get("kart_numarasi") or "")
            son_kullanma = (form_data.get("kart_son_kullanma") or "").strip()
            cvv = self._clean_digits(form_data.get("kart_cvv") or "")

            if len(kart_sahibi) < 3 or len(kart_sahibi) > 100:
                raise ValueError("Demo kart üzerindeki ad soyad en az 3 karakter olmalıdır.")

            if len(kart_no) != 16:
                raise ValueError("Demo kart numarası 16 haneli olmalıdır.")

            if not self._validate_expiry(son_kullanma):
                raise ValueError("Son kullanma tarihi AA/YY biçiminde olmalıdır (örn. 12/28).")

            if len(cvv) not in (3, 4):
                raise ValueError("Demo güvenlik kodu (CVV) 3 veya 4 haneli olmalıdır.")

            # Gerçek kart bilgisi asla saklanmaz, yalnızca son 4 hane demo etiketi için kullanılır
            son_dort = kart_no[-4:]
            label = f"Kredi Kartı (Demo **** {son_dort})"

            return PaymentResult(
                success=True,
                record_payment=True,
                payment_method_label=label[:50],
                initial_order_status="Ödeme Bekliyor",
                transaction_ref=tx_ref,
                message="Demo kredi kartı ödemesi onaylandı."
            )

        if method == "havale_demo":
            return PaymentResult(
                success=True,
                record_payment=True,
                payment_method_label="Havale / EFT (Demo)",
                initial_order_status="Ödeme Bekliyor",
                transaction_ref=tx_ref,
                message="Demo havale/EFT bildirimi onaylandı."
            )

        if method == "kapida_odeme_demo":
            return PaymentResult(
                success=True,
                record_payment=False,
                payment_method_label="Kapıda Ödeme (Demo)",
                initial_order_status="Onay Bekliyor",
                transaction_ref=tx_ref,
                message="Kapıda ödeme siparişi oluşturuldu."
            )

        # Geriye dönük uyumluluk ("Demo Ödeme (Test)")
        return PaymentResult(
            success=True,
            record_payment=True,
            payment_method_label="Demo Ödeme (Test)",
            initial_order_status="Ödeme Bekliyor",
            transaction_ref=tx_ref,
            message="Demo ödeme onaylandı."
        )
