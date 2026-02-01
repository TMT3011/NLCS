import os
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog

# Import các module từ gói core của bạn
from core.security import SecurityCore
from core.storage_manager import VaultManager
from core.os_adapter import OSAdapter

class USBVaultApp:
    def __init__(self, root):
        self.root = root
        self.root.title("USB Secure Vault Pro - Niên Luận")
        self.root.geometry("600x650")
        
        # Biến trạng thái
        self.usb_path = ""
        self.active_cipher = None
        self.active_vault = ""
        self.data_blocks = []
        self.current_password = "" # Lưu tạm để refresh list nếu cần

        self._build_ui()

    def _build_ui(self):
        tk.Label(self.root, text="QUẢN LÝ PHÂN VÙNG ẢO USB", font=("Arial", 15, "bold")).pack(pady=10)
        
        # Frame điều khiển phân vùng
        btn_frame = tk.Frame(self.root)
        btn_frame.pack(pady=10)
        tk.Button(btn_frame, text="1. Chọn USB", command=self.select_usb).pack(side=tk.LEFT, padx=5)
        tk.Button(btn_frame, text="2. Tạo Phân Vùng", command=self.create_vault, bg="lightblue").pack(side=tk.LEFT, padx=5)
        tk.Button(btn_frame, text="3. Mở Phân Vùng", command=self.open_vault, bg="lightgreen").pack(side=tk.LEFT, padx=5)

        # Danh sách Treeview
        self.tree = ttk.Treeview(self.root, columns=("name"), show="headings", height=15)
        self.tree.heading("name", text="Tên tệp tin trong vùng ẩn (Đã giải mã)")
        self.tree.column("name", width=500)
        self.tree.pack(pady=10, padx=20)

        # Frame thao tác dữ liệu
        act_frame = tk.Frame(self.root)
        act_frame.pack(pady=10)
        tk.Button(act_frame, text="Ghi file vào", command=self.add_file, width=15).pack(side=tk.LEFT, padx=10)
        tk.Button(act_frame, text="Khôi phục file", command=self.restore_file, width=15).pack(side=tk.LEFT, padx=10)
        tk.Button(act_frame, text="Đóng vùng", command=self.close_vault, width=15, bg="orange").pack(side=tk.LEFT, padx=10)

    # --- LOGIC ĐIỀU KHIỂN ---

    def select_usb(self):
        self.usb_path = filedialog.askdirectory(title="Chọn thư mục gốc USB")
        if self.usb_path: 
            messagebox.showinfo("USB", f"Đã kết nối: {self.usb_path}")

    def create_vault(self):
        if not self.usb_path:
            messagebox.showwarning("Lỗi", "Vui lòng chọn USB trước!")
            return
        
        name = simpledialog.askstring("Tên vùng", "Nhập tên phân vùng (Ví dụ: MyData):")
        if not name: return
        
        size = simpledialog.askfloat("Dung lượng", "Nhập dung lượng chiếm dụng (GB):", minvalue=0.1)
        if not size: return

        pw = simpledialog.askstring("Mật khẩu", "Thiết lập mật khẩu bảo vệ:", show="*")
        if not pw: return

        try:
            v_name = f"{name}.sys"
            salt = os.urandom(16)
            mgr = VaultManager(self.usb_path, v_name)
            # Tạo file container 
            mgr.create_vault(size, salt, 200_000)
            # Ẩn file
            OSAdapter.hide_file(mgr.vault_path)
            messagebox.showinfo("Thành công", f"Đã tạo phân vùng ẩn {v_name} và chiếm {size}GB!")
        except Exception as e:
            messagebox.showerror("Lỗi hệ thống", str(e))

    def open_vault(self):
        if not self.usb_path: return
        
        # Tìm các file .sys có sẵn trên USB
        vaults = [f for f in os.listdir(self.usb_path) if f.endswith(".sys")]
        if not vaults:
            messagebox.showinfo("Thông tin", "Không tìm thấy phân vùng nào trên USB.")
            return

        # Cửa sổ phụ chọn Vault (Sơ khai)
        v_name = simpledialog.askstring("Mở vùng", f"Nhập tên vùng muốn mở ({', '.join(vaults)}):")
        if v_name not in vaults: return

        pw = simpledialog.askstring("Xác thực", f"Nhập mật khẩu cho {v_name}:", show="*")
        if not pw: return

        try:
            mgr = VaultManager(self.usb_path, v_name)
            salt, iters = mgr.read_metadata()
            # Đúc khóa
            key = SecurityCore.derive_key(pw, salt, iters)
            self.active_cipher = SecurityCore.get_cipher(key)
            self.active_vault = v_name
            self.current_password = pw
            
            self.refresh_list()
            messagebox.showinfo("Thành công", "Đã mở khóa phân vùng!")
        except Exception:
            messagebox.showerror("Lỗi", "Mật khẩu sai hoặc phân vùng bị hỏng!")

    def refresh_list(self):
        """Giải mã toàn bộ tiêu đề file và nạp lên Treeview"""
        if not self.active_vault or not self.active_cipher: return
        
        for i in self.tree.get_children(): self.tree.delete(i)
        
        mgr = VaultManager(self.usb_path, self.active_vault)
        self.data_blocks = mgr.read_all_blocks()
        
        for block in self.data_blocks:
            try:
                # Giải mã khối dữ liệu
                decrypted_data = self.active_cipher.decrypt(block)
                # Tách tên file (Tên|Dữ liệu)
                filename = decrypted_data.split(b"|", 1)[0].decode()
                self.tree.insert("", "end", values=(filename,))
            except:
                continue

    # --- ĐÂY LÀ HÀM ADD_FILE BẠN ĐANG THIẾU ---
    def add_file(self):
        if not self.active_cipher:
            messagebox.showwarning("Cảnh báo", "Hãy mở phân vùng trước!")
            return
            
        file_to_add = filedialog.askopenfilename(title="Chọn file muốn giấu")
        if not file_to_add: return
        
        try:
            filename = os.path.basename(file_to_add)
            with open(file_to_add, "rb") as f:
                raw_data = f.read()
            
            # Đóng gói: "TenFile.ext|NoiDungFile"
            combined_data = filename.encode() + b"|" + raw_data
            
            # Mã hóa
            encrypted_block = self.active_cipher.encrypt(combined_data)
            
            # Ghi vào phân vùng
            mgr = VaultManager(self.usb_path, self.active_vault)
            mgr.write_block(encrypted_block)
            
            self.refresh_list()
            messagebox.showinfo("Xong", f"Đã ghi thành công file '{filename}' vào vùng ẩn.")
        except Exception as e:
            messagebox.showerror("Lỗi ghi file", str(e))

    def restore_file(self):
        if not self.active_cipher: return
        
        selected_item = self.tree.selection()
        if not selected_item: return
        
        index = self.tree.index(selected_item[0])
        block = self.data_blocks[index]
        
        try:
            decrypted = self.active_cipher.decrypt(block)
            name, content = decrypted.split(b"|", 1)
            
            save_path = filedialog.asksaveasfilename(initialfile=name.decode())
            if save_path:
                with open(save_path, "wb") as f:
                    f.write(content)
                messagebox.showinfo("Thành công", "Đã khôi phục file về máy tính.")
        except Exception as e:
            messagebox.showerror("Lỗi khôi phục", str(e))

    def close_vault(self):
        self.active_cipher = None
        self.active_vault = ""
        self.current_password = ""
        for i in self.tree.get_children(): self.tree.delete(i)
        messagebox.showinfo("Đã khóa", "Đã đóng phân vùng và xóa khóa tạm thời.")

if __name__ == "__main__":
    root = tk.Tk()
    app = USBVaultApp(root)
    root.mainloop()