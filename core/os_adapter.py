import os

class OSAdapter:
    @staticmethod
    def hide_file(path):
        if(os.name=='nt'):
            try:
                import ctypes
                ctypes.windll.kernel32.SetFileAttributesW(path, 0x02|0x04)
            except:
                os.system(f'attrib +h +s "{path}"')