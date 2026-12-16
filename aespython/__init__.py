__all__ = 'AESCipher','expandKey','Mode','CBCMode','CBCMode','CFBMode','OFBMode'
class Mode:
    __slots__ = "_iv", "_block_cipher"

    def __init__(self, block_cipher):
        self._block_cipher = block_cipher
        self._iv = (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)

    def set_iv(self, iv):
        if len(iv) != 16:raise ValueError("Expected iv to have length %d, but had length %d"%(len(self._iv), len(iv)))
        self._iv = iv

    def encrypt(self, data):
        """Encrypt data, whose length must be a multiple of 16. Returns bytes"""
        return self._each_block(self.encrypt_block, data)

    def decrypt(self, data):
        """Decrypt data, whose length must be a multiple of 16. Returns bytes"""
        return self._each_block(self.decrypt_block, data)

    def _each_block(self, func, data):
        data = _check(data)
        return b''.join([bytes(func(data[i:i+16])) for i in range(0, len(data), 16)])
from .aes_cipher import AESCipher, _check
from .key_expander import expandKey
from .cbc_mode import CBCMode
from .cfb_mode import CFBMode
from .ofb_mode import OFBMode
