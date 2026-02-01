import os
import struct
from .security import SecurityCore

class VaultManager:
    def __init__(self, usb_path, vault_name):
        self.vault_path=os.path.join(usb_path,vault_name)

    def create_vault(self, size_gb, salt, iters):
        size_bytes=int(size_gb*1024**3)
        with open(self.vault_path, "wb") as f:
            f.write(SecurityCore.HEADER)
            f.write(struct.pack("I", iters))
            f.write(salt)
            f.seek(size_bytes-1)
            f.write(b'\0')

    def read_metadata(self):
        if not os.path.exists(self.vault_path):
            raise FileNotFoundError("Khong tim thay phan vung")
        with open(self.vault_path,"rb") as f:
            header=f.read(len(SecurityCore.HEADER))
            if(header!=SecurityCore.HEADER):
                raise ValueError("dinh dang khong hop le")
            iters=struct.unpack("I",f.read(4))[0]
            salt=f.read(16)
            return salt, iters
        
    def read_all_blocks(self):
        blocks=[]
        with open(self.vault_path,"rb") as f:
            f.read(33)
            while True:
                size_raw=f.read(4)
                if not size_raw or size_raw==b"\0\0\0\0": break
                length=struct.unpack("I", size_raw)[0]
                blocks.append(f.read(length))
            return blocks
        
    def write_block(self, encrypted_data):
        with open(self.vault_path,"rb+") as f:
            f.read(33)
            while True:
                pos=f.tell()
                size_raw=f.read(4)
                if not size_raw or size_raw==b"\0\0\0\0":
                    f.seek(pos)
                    break
                length=struct.unpack("I",size_raw)[0]
                f.seek(length, 1)
            
            f.write(struct.pack("I",len(encrypted_data)))
            f.write(encrypted_data)