import sys
import secrets
import random
from PyQt6.QtWidgets import (QApplication, QMainWindow, QVBoxLayout, QHBoxLayout, 
                             QWidget, QLabel, QLineEdit, QTextEdit, QPushButton, 
                             QMessageBox, QStatusBar, QGridLayout, QGroupBox)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont
from datetime import datetime

# ======================
# AES LOGIC (tự viết ở đây, không cần demo.py)
# ======================
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

def aes_encrypt(plain_text: str, key: bytes) -> bytes:
    """Mã hóa AES-CBC, trả về IV + ciphertext"""
    cipher = AES.new(key, AES.MODE_CBC)
    plain_bytes = plain_text.encode("utf-8")
    encrypted_bytes = cipher.encrypt(pad(plain_bytes, AES.block_size))
    return cipher.iv + encrypted_bytes  # ghép IV vào đầu

def aes_decrypt(encrypted_bytes: bytes, key: bytes) -> str:
    """Giải mã AES-CBC, dữ liệu vào phải có IV ở đầu"""
    iv = encrypted_bytes[:AES.block_size]
    ciphertext = encrypted_bytes[AES.block_size:]
    cipher = AES.new(key, AES.MODE_CBC, iv=iv)
    decrypted_bytes = unpad(cipher.decrypt(ciphertext), AES.block_size)
    return decrypted_bytes.decode("utf-8")

# ======================
# GUI APP
# ======================
class AESApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Công cụ Mã hóa/Giải mã AES")
        self.setGeometry(100, 100, 800, 700) # Tăng kích thước cửa sổ

        # Central widget
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        main_layout = QVBoxLayout(central_widget)

        # Title
        title_label = QLabel("Công cụ Mã hóa và Giải mã AES")
        title_font = QFont()
        title_font.setPointSize(24)
        title_font.setBold(True)
        title_label.setFont(title_font)
        title_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        main_layout.addWidget(title_label)

        # Main grid layout
        grid_layout = QGridLayout()
        main_layout.addLayout(grid_layout)

        # Key group
        key_group = QGroupBox("🔑 Cấu hình Key")
        key_layout = QHBoxLayout(key_group)
        key_label = QLabel("Key (16/24/32 bytes text/hex):")
        self.key_entry = QLineEdit()
        self.key_entry.setPlaceholderText("Nhập key hoặc tạo ngẫu nhiên")
        self.gen_key_btn = QPushButton("Tạo Key")
        self.gen_key_btn.setToolTip("Tạo key 128-bit (16 bytes) ngẫu nhiên dạng hex")
        self.gen_key_btn.clicked.connect(self.generate_random_key)
        key_layout.addWidget(key_label)
        key_layout.addWidget(self.key_entry)
        key_layout.addWidget(self.gen_key_btn)
        grid_layout.addWidget(key_group, 0, 0, 1, 2)

        # Input group
        input_group = QGroupBox("📥 Văn bản gốc")
        input_layout = QVBoxLayout(input_group)
        self.input_text = QTextEdit()
        self.input_text.setPlaceholderText("Nhập văn bản cần mã hóa hoặc ciphertext (dạng hex) để giải mã...")
        self.gen_text_btn = QPushButton("Tạo văn bản mẫu")
        self.gen_text_btn.clicked.connect(self.generate_sample_text)
        input_layout.addWidget(self.input_text)
        input_layout.addWidget(self.gen_text_btn)
        grid_layout.addWidget(input_group, 1, 0)

        # Output group
        output_group = QGroupBox("📤 Kết quả")
        output_layout = QVBoxLayout(output_group)
        self.output_text = QTextEdit()
        self.output_text.setReadOnly(True)
        self.output_text.setPlaceholderText("Kết quả mã hóa/giải mã sẽ xuất hiện ở đây...")
        output_layout.addWidget(self.output_text)
        grid_layout.addWidget(output_group, 1, 1)

        # Actions group
        actions_group = QGroupBox("⚙️ Chức năng")
        actions_layout = QHBoxLayout(actions_group)
        self.encrypt_btn = QPushButton("Mã hóa")
        self.encrypt_btn.clicked.connect(self.encrypt_text)
        self.decrypt_btn = QPushButton("Giải mã")
        self.decrypt_btn.clicked.connect(self.decrypt_text)
        self.clear_all_btn = QPushButton("Xóa tất cả")
        self.clear_all_btn.clicked.connect(self.clear_all_inputs)
        actions_layout.addWidget(self.encrypt_btn)
        actions_layout.addWidget(self.decrypt_btn)
        actions_layout.addWidget(self.clear_all_btn)
        grid_layout.addWidget(actions_group, 2, 0, 1, 2)

        # Details group
        details_group = QGroupBox("📝 Chi tiết quá trình")
        details_layout = QVBoxLayout(details_group)
        self.details_text = QTextEdit()
        self.details_text.setReadOnly(True)
        self.clear_details_btn = QPushButton("Xóa chi tiết")
        self.clear_details_btn.clicked.connect(self.clear_details)
        details_layout.addWidget(self.details_text)
        details_layout.addWidget(self.clear_details_btn, alignment=Qt.AlignmentFlag.AlignRight)
        main_layout.addWidget(details_group)

        # Status bar
        self.status_bar = QStatusBar()
        self.status_bar.showMessage("Sẵn sàng")
        self.setStatusBar(self.status_bar)

        # Stylesheet
        self.apply_stylesheet()

    def apply_stylesheet(self):
        self.setStyleSheet("""
            QMainWindow {
                background-color: #282c34;
            }
            QGroupBox {
                color: #abb2bf;
                font-size: 16px;
                font-weight: bold;
                border: 1px solid #3e4451;
                border-radius: 8px;
                margin-top: 10px;
                padding: 15px 10px 10px 10px;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                subcontrol-position: top left;
                padding: 0 5px;
                left: 10px;
            }
            QLabel {
                color: #abb2bf;
                font-size: 14px;
            }
            QLineEdit, QTextEdit {
                background-color: #21252b;
                color: #abb2bf;
                border: 1px solid #3e4451;
                border-radius: 5px;
                padding: 8px;
                font-size: 14px;
            }
            QLineEdit:focus, QTextEdit:focus {
                border: 1px solid #61afef;
            }
            QPushButton {
                color: #ffffff;
                border: 1px solid #61afef;
                padding: 8px 16px;
                border-radius: 5px;
                font-size: 14px;
                font-weight: bold;
                background-color: #61afef;
            }
            QPushButton:hover {
                background-color: #5295cf;
                border: 1px solid #5295cf;
            }
            QPushButton:pressed {
                background-color: #447fb1;
            }
            QStatusBar {
                color: #98c379;
            }
            QStatusBar::item {
                border: none;
            }
            QToolTip {
                background-color: #21252b;
                color: #abb2bf;
                border: 1px solid #3e4451;
            }
        """)
        # Specific button styles
        self.encrypt_btn.setStyleSheet("background-color: #98c379; border-color: #98c379;") # Green
        self.decrypt_btn.setStyleSheet("background-color: #e06c75; border-color: #e06c75;") # Red
        self.gen_key_btn.setStyleSheet("background-color: #e5c07b; border-color: #e5c07b; color: #282c34;") # Yellow
        self.gen_text_btn.setStyleSheet("background-color: #c678dd; border-color: #c678dd;") # Purple
        self.clear_all_btn.setStyleSheet("background-color: #56b6c2; border-color: #56b6c2;") # Cyan
        self.clear_details_btn.setStyleSheet("background-color: #3e4451; border-color: #3e4451;")

    def validate_key(self, key_str):
        """Chuyển key sang bytes (16,24,32 ký tự hoặc hex)"""
        self.log_step(f"Đang kiểm tra key: '{key_str}'")
        try:
            # Thử giải mã hex trước
            if len(key_str) in (32, 48, 64):
                try:
                    key_bytes = bytes.fromhex(key_str)
                    self.log_step(f"Key được nhận dạng là hex, độ dài: {len(key_bytes)} bytes.")
                    return key_bytes
                except ValueError:
                    self.log_step("Key không phải là hex hợp lệ, thử dạng text.")
            
            # Nếu không phải hex, thử dạng text
            if len(key_str) in (16, 24, 32):
                key_bytes = key_str.encode("utf-8")
                self.log_step(f"Key được nhận dạng là text, độ dài: {len(key_bytes)} bytes.")
                return key_bytes
            
            raise ValueError(f"Key phải là 16, 24, 32 ký tự text hoặc 32, 48, 64 ký tự hex. Độ dài hiện tại: {len(key_str)}")

        except Exception as e:
            self.log_step(f"Lỗi key: {e}")
            raise

    def log_step(self, message: str):
        ts = datetime.now().strftime("%H:%M:%S")
        self.details_text.append(f"[{ts}] {message}")

    def clear_details(self):
        self.details_text.clear()
        self.status_bar.showMessage("Đã xóa chi tiết quá trình.", 3000)

    def encrypt_text(self):
        self.log_step("--- Bắt đầu quá trình mã hóa ---")
        try:
            key_str = self.key_entry.text().strip()
            plain_text = self.input_text.toPlainText().strip()

            if not key_str or not plain_text:
                QMessageBox.warning(self, "Thiếu thông tin", "Vui lòng nhập key và văn bản cần mã hóa.")
                self.log_step("Lỗi: Key hoặc văn bản trống.")
                return

            key_bytes = self.validate_key(key_str)
            self.log_step(f"Văn bản gốc: \"{plain_text[:50]}...\"")
            
            encrypted_bytes = aes_encrypt(plain_text, key_bytes)
            encrypted_hex = encrypted_bytes.hex()
            
            self.log_step(f"IV (16 bytes đầu): {encrypted_bytes[:16].hex()}")
            self.log_step(f"Ciphertext: {encrypted_bytes[16:].hex()}")
            self.log_step(f"Kết quả (IV + Ciphertext) hex: {encrypted_hex}")

            self.output_text.setPlainText(encrypted_hex)
            self.input_text.setPlainText(encrypted_hex) # Tự động điền kết quả vào ô input
            QApplication.clipboard().setText(encrypted_hex)
            self.status_bar.showMessage("Mã hóa thành công! Kết quả (hex) đã được sao chép.", 5000)
            self.log_step("--- Kết thúc mã hóa ---")

        except Exception as e:
            error_msg = f"Lỗi mã hóa: {e}"
            self.log_step(error_msg)
            QMessageBox.critical(self, "Lỗi mã hóa", error_msg)
            self.status_bar.showMessage("Lỗi trong quá trình mã hóa.", 5000)
            self.log_step("--- Kết thúc mã hóa với lỗi ---")

    def decrypt_text(self):
        self.log_step("--- Bắt đầu quá trình giải mã ---")
        try:
            key_str = self.key_entry.text().strip()
            encrypted_hex = self.input_text.toPlainText().strip()

            if not key_str or not encrypted_hex:
                QMessageBox.warning(self, "Thiếu thông tin", "Vui lòng nhập key và ciphertext (dạng hex).")
                self.log_step("Lỗi: Key hoặc ciphertext trống.")
                return

            key_bytes = self.validate_key(key_str)
            self.log_step(f"Ciphertext (hex) đầu vào: {encrypted_hex[:50]}...")

            encrypted_bytes = bytes.fromhex(encrypted_hex)
            self.log_step(f"IV (16 bytes đầu): {encrypted_bytes[:16].hex()}")
            self.log_step(f"Ciphertext: {encrypted_bytes[16:].hex()}")

            decrypted_text = aes_decrypt(encrypted_bytes, key_bytes)
            
            self.output_text.setPlainText(decrypted_text)
            self.log_step(f"Giải mã thành công. Văn bản gốc: \"{decrypted_text[:50]}...\"")
            self.status_bar.showMessage("Giải mã thành công!", 5000)
            self.log_step("--- Kết thúc giải mã ---")

        except ValueError as e:
            # Lỗi cụ thể cho padding hoặc hex
            error_msg = f"Lỗi giải mã: {e}. Có thể do key sai, dữ liệu không phải hex, hoặc lỗi padding."
            self.log_step(error_msg)
            QMessageBox.critical(self, "Lỗi giải mã", error_msg)
            self.status_bar.showMessage("Lỗi giải mã. Kiểm tra lại key và dữ liệu.", 5000)
            self.log_step("--- Kết thúc giải mã với lỗi ---")
        except Exception as e:
            error_msg = f"Lỗi không xác định: {e}"
            self.log_step(error_msg)
            QMessageBox.critical(self, "Lỗi không xác định", error_msg)
            self.status_bar.showMessage("Đã xảy ra lỗi không xác định.", 5000)
            self.log_step("--- Kết thúc giải mã với lỗi ---")

    def clear_output(self):
        self.output_text.clear()
        self.status_bar.showMessage("Đã xóa kết quả.", 3000)

    def generate_random_key(self):
        random_key_bytes = secrets.token_bytes(16) # 128-bit key
        random_key_hex = random_key_bytes.hex()
        self.key_entry.setText(random_key_hex)
        self.log_step(f"Đã tạo key 128-bit ngẫu nhiên: {random_key_hex}")
        self.status_bar.showMessage("Đã tạo key 128-bit ngẫu nhiên (dạng hex).", 5000)

    def generate_sample_text(self):
        sample_texts = [
            "An toàn bảo mật thông tin.",
            "Hệ mã hóa đối xứng AES (Advanced Encryption Standard).",
            "Đây là một đoạn văn bản mẫu để kiểm tra chức năng mã hóa.",
            "Lớp AT19A - Học viện Công nghệ Bưu chính Viễn thông.",
            "Mã hóa AES với chế độ CBC (Cipher Block Chaining).",
        ]
        selected_text = random.choice(sample_texts)
        self.input_text.setPlainText(selected_text)
        self.log_step(f"Đã tạo văn bản mẫu: \"{selected_text}\"")
        self.status_bar.showMessage("Đã tạo văn bản mẫu.", 3000)

    def clear_all_inputs(self):
        self.key_entry.clear()
        self.input_text.clear()
        self.output_text.clear()
        self.details_text.clear()
        self.log_step("Đã xóa tất cả các trường.")
        self.status_bar.showMessage("Đã xóa tất cả.", 3000)

def main():
    app = QApplication(sys.argv)
    window = AESApp()
    window.show()
    sys.exit(app.exec())

if __name__ == "__main__":
    main()
