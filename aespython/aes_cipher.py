#!/usr/bin/env python
"""
AES Block Cipher.

Performs single block cipher decipher operations on a 16 element list of integers.
These integers represent 8 bit bytes in a 128 bit block.
The result of cipher or decipher operations is the transformed 16 element tuple of integers.

cipher_blocks & decipher_blocks process many independent blocks at once, returning bytes.

Algorithm per NIST FIPS-197 http://csrc.nist.gov/publications/fips/fips197/fips-197.pdf

Copyright (c) 2010, Adam Newman http://www.caller9.com/
Licensed under the MIT license http://www.opensource.org/licenses/mit-license.php
"""
__all__ = "AESCipher",

from .aes_tables import sbox,i_sbox,enc_table,dec_table,bulk_enc,bulk_dec
_int=int.from_bytes
#Below these block counts, going one block at a time is faster
_MIN_CIPHER=10
_MIN_DECIPHER=14

def _check(data):
    if len(data)&15:raise ValueError("Expected data length to be a multiple of 16, but had length %d"%len(data))
    return bytes(data)

class AESCipher:
    __slots__ = "_first", "_rounds", "_last", "_inv_rounds"
    def __init__(self,expanded_key):
        keys=[_int(expanded_key[i:i+16],'big') for i in range(0,len(expanded_key),16)]
        self._first=keys[0]
        self._rounds=keys[1:-1]
        self._last=keys[-1]
        self._inv_rounds=None

    def _make_inv_rounds(self):
        """Round keys for decryption: reversed, with inverse MixColumns applied. Made on first use"""
        keys=[]
        for key in reversed(self._rounds):
            key=key.to_bytes(16,'big')
            mixed=0
            #sbox cancels the inverse sbox in dec_table, i*5 cancels its row shift
            for i in range(16):mixed^=dec_table[i][sbox[key[i*5%16]]]
            keys.append(mixed)
        self._inv_rounds=keys
        return keys

    def cipher_block(self,block,s=sbox,tables=enc_table):
        if len(block)!=16:raise ValueError("Expected block to have length 16, but had length %d"%len(block))
        t0,t1,t2,t3,t4,t5,t6,t7,t8,t9,ta,tb,tc,td,te,tf=tables
        s0,s1,s2,s3,s4,s5,s6,s7,s8,s9,sa,sb,sc,sd,se,sf=(_int(block,'big')^self._first).to_bytes(16,'big')
        for key in self._rounds:
            s0,s1,s2,s3,s4,s5,s6,s7,s8,s9,sa,sb,sc,sd,se,sf=(t0[s0]^t1[s1]^t2[s2]^t3[s3]^t4[s4]^t5[s5]^t6[s6]^t7[s7]^t8[s8]^t9[s9]^ta[sa]^tb[sb]^tc[sc]^td[sd]^te[se]^tf[sf]^key).to_bytes(16,'big')
        return tuple((_int((s[s0],s[s5],s[sa],s[sf],s[s4],s[s9],s[se],s[s3],s[s8],s[sd],s[s2],s[s7],s[sc],s[s1],s[s6],s[sb]),'big')^self._last).to_bytes(16,'big'))

    def decipher_block(self,block,s=i_sbox,tables=dec_table):
        if len(block)!=16:raise ValueError("Expected block to have length 16, but had length %d"%len(block))
        t0,t1,t2,t3,t4,t5,t6,t7,t8,t9,ta,tb,tc,td,te,tf=tables
        s0,s1,s2,s3,s4,s5,s6,s7,s8,s9,sa,sb,sc,sd,se,sf=(_int(block,'big')^self._last).to_bytes(16,'big')
        for key in self._inv_rounds or self._make_inv_rounds():
            s0,s1,s2,s3,s4,s5,s6,s7,s8,s9,sa,sb,sc,sd,se,sf=(t0[s0]^t1[s1]^t2[s2]^t3[s3]^t4[s4]^t5[s5]^t6[s6]^t7[s7]^t8[s8]^t9[s9]^ta[sa]^tb[sb]^tc[sc]^td[sd]^te[se]^tf[sf]^key).to_bytes(16,'big')
        return tuple((_int((s[s0],s[sd],s[sa],s[s7],s[s4],s[s1],s[se],s[sb],s[s8],s[s5],s[s2],s[sf],s[sc],s[s9],s[s6],s[s3]),'big')^self._first).to_bytes(16,'big'))

    #The bulk methods hold 16 big ints. Number i has byte i of every block,
    #so each translate or xor works on all blocks at once.

    def cipher_blocks(self,data):
        """Encrypt each 16 byte block of data on its own. Returns bytes"""
        data=_check(data)
        n=len(data)//16
        if n<_MIN_CIPHER:
            return b''.join([bytes(self.cipher_block(data[i:i+16])) for i in range(0,n*16,16)])
        s1,s2=bulk_enc
        ones=_int(b'\1'*n,'big') #ones*k repeats byte k for every block
        state=[_int(data[i::16],'big')^ones*k for i,k in enumerate(self._first.to_bytes(16,'big'))]
        for key in self._rounds:
            key=key.to_bytes(16,'big')
            state=[x.to_bytes(n,'big') for x in state]
            x1=[_int(x.translate(s1),'big') for x in state]
            x2=[_int(x.translate(s2),'big') for x in state]
            state=[]
            for a in 0,4,8,12:
                b=(a+5)%16;c=(a+10)%16;d=(a+15)%16
                a1=x1[a];b1=x1[b];c1=x1[c];d1=x1[d]
                a2=x2[a];b2=x2[b];c2=x2[c];d2=x2[d]
                state+=(a2^b2^b1^c1^d1^ones*key[a],
                    a1^b2^c2^c1^d1^ones*key[a+1],
                    a1^b1^c2^d2^d1^ones*key[a+2],
                    a2^a1^b1^c1^d2^ones*key[a+3])
        out=bytearray(n*16)
        for i,k in enumerate(self._last.to_bytes(16,'big')):
            out[i::16]=(_int(state[i*5%16].to_bytes(n,'big').translate(s1),'big')^ones*k).to_bytes(n,'big')
        return bytes(out)

    def decipher_blocks(self,data):
        """Decrypt each 16 byte block of data on its own. Returns bytes"""
        data=_check(data)
        n=len(data)//16
        if n<_MIN_DECIPHER:
            return b''.join([bytes(self.decipher_block(data[i:i+16])) for i in range(0,n*16,16)])
        s,g0,g1,g2,g3=bulk_dec
        ones=_int(b'\1'*n,'big')
        state=[_int(data[i::16],'big')^ones*k for i,k in enumerate(self._last.to_bytes(16,'big'))]
        for key in self._inv_rounds or self._make_inv_rounds():
            key=key.to_bytes(16,'big')
            state=[x.to_bytes(n,'big') for x in state]
            x0=[_int(x.translate(g0),'big') for x in state]
            x1=[_int(x.translate(g1),'big') for x in state]
            x2=[_int(x.translate(g2),'big') for x in state]
            x3=[_int(x.translate(g3),'big') for x in state]
            state=[]
            for a in 0,4,8,12:
                b=(a+13)%16;c=(a+10)%16;d=(a+7)%16
                state+=(x0[a]^x1[b]^x2[c]^x3[d]^ones*key[a],
                    x3[a]^x0[b]^x1[c]^x2[d]^ones*key[a+1],
                    x2[a]^x3[b]^x0[c]^x1[d]^ones*key[a+2],
                    x1[a]^x2[b]^x3[c]^x0[d]^ones*key[a+3])
        out=bytearray(n*16)
        for i,k in enumerate(self._first.to_bytes(16,'big')):
            out[i::16]=(_int(state[i*13%16].to_bytes(n,'big').translate(s),'big')^ones*k).to_bytes(n,'big')
        return bytes(out)
