import struct
D=open("/tmp/claude-0/s/993809512777/kc/kernelcache.raw","rb").read()
OBJ=0xfffffff009a9bf0c
CTRL=0xfffffff00a3753cc          # ml_static_mfree: control positivo, debe salir con ramas
segs=[]
n,_=struct.unpack_from("<II",D,16); o=32
for _ in range(n):
    c,cs=struct.unpack_from("<II",D,o)
    if c==0x19:
        nm=D[o+8:o+24].rstrip(b"\0").decode()
        va,vs,fo,fs=struct.unpack_from("<QQQQ",D,o+24)
        mx,ip=struct.unpack_from("<ii",D,o+56)
        if vs and (ip & 1): segs.append((va,vs,fo,min(fs,vs),nm))
    o+=cs
print("segmentos ejecutables raiz:", [(n,hex(v),hex(s)) for v,s,_,_,n in segs])

def busca(destino):
    bl=[]; b=[]; adrp=[]
    pag=destino & ~0xFFF; baj=destino & 0xFFF
    for va0,vs,fo,fs,nm in segs:
        buf=D[fo:fo+fs]
        for i in range(0,len(buf)-3,4):
            w=struct.unpack_from("<I",buf,i)[0]
            pc=va0+i
            op=w>>26
            if op==0x25 or op==0x05:          # BL / B
                imm=w & 0x3FFFFFF
                if imm & 0x2000000: imm-=0x4000000
                if pc+imm*4==destino: (bl if op==0x25 else b).append(pc)
            elif (w & 0x9F000000)==0x90000000:  # ADRP
                immlo=(w>>29)&3; immhi=(w>>5)&0x7FFFF
                v=(immhi<<2)|immlo
                if v & 0x40000: v-=0x80000
                if (pc & ~0xFFF)+v*0x1000==pag:
                    # mira si la siguiente instruccion suma el resto
                    if i+4 < len(buf)-3:
                        w2=struct.unpack_from("<I",buf,i+4)[0]
                        if (w2 & 0xFF800000)==0x91000000 and ((w2>>10)&0xFFF)==baj:
                            adrp.append(pc)
    return bl,b,adrp

for nom,d in (("ESCRITOR DEL ANILLO",OBJ),("CONTROL ml_static_mfree",CTRL)):
    bl,b,ad=busca(d)
    print("\n%s  0x%x" % (nom,d))
    print("   BL directos      : %d %s" % (len(bl),[hex(x) for x in bl[:6]]))
    print("   B  directos      : %d %s" % (len(b),[hex(x) for x in b[:6]]))
    print("   ADRP+ADD exactos : %d %s" % (len(ad),[hex(x) for x in ad[:6]]))
