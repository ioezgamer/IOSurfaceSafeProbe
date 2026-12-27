import struct
D=open("/tmp/claude-0/s/993809512777/kc/kernelcache.raw","rb").read()
BASE=0xfffffff007004000
OBJ=0xfffffff009a9bf0c          # el escritor del anillo
RING=0xfffffff00af0c280

# --- mapa VA -> fileoff a partir de los segmentos raiz
segs=[]
n,_=struct.unpack_from("<II",D,16); o=32
fx=None
for _ in range(n):
    c,cs=struct.unpack_from("<II",D,o)
    if c==0x19:
        nm=D[o+8:o+24].rstrip(b"\0").decode()
        va,vs,fo,fs=struct.unpack_from("<QQQQ",D,o+24)
        if vs: segs.append((va,vs,fo,fs,nm))
    elif c==0x80000034:                      # LC_DYLD_CHAINED_FIXUPS
        fx=struct.unpack_from("<II",D,o+8)   # dataoff, datasize
    o+=cs
def off(va):
    for va0,vs,fo,fs,_ in segs:
        if va0<=va<va0+vs and va-va0<fs: return fo+(va-va0)
    return None

print("LC_DYLD_CHAINED_FIXUPS en dataoff=0x%x size=0x%x" % fx)

# --- recorrer las cadenas de verdad
hdr=fx[0]
fs_ver,starts_off,imports_off,syms_off,icount,iformat,sym_fmt=struct.unpack_from("<7I",D,hdr)
so=hdr+starts_off
nseg=struct.unpack_from("<I",D,so)[0]
objetivos=set(); total=0
for i in range(nseg):
    soff=struct.unpack_from("<I",D,so+4+4*i)[0]
    if soff==0: continue
    si=so+soff
    size,page_size,ptr_fmt,seg_off,maxvp,page_count=struct.unpack_from("<IHHQIH",D,si)
    starts=si+22
    for pg in range(page_count):
        st=struct.unpack_from("<H",D,starts+2*pg)[0]
        if st==0xFFFF: continue
        cur=seg_off+pg*page_size+st
        while True:
            w=struct.unpack_from("<Q",D,cur)[0]
            auth=(w>>63)&1
            tgt=BASE+(w&0xFFFFFFFF) if auth else BASE+(w&0x3FFFFFFFFFF)
            objetivos.add(tgt); total+=1
            nxt=(w>>51)&0x7FF
            if nxt==0: break
            cur+=nxt*4
print("ranuras de puntero recorridas: %d, objetivos distintos: %d" % (total,len(objetivos)))
# control: un objetivo conocido
print("control  0xfffffff00a870810 esta entre los objetivos:", 0xfffffff00a870810 in objetivos)

print()
print("=== APUNTA ALGUN PUNTERO AL ESCRITOR DEL ANILLO? ===")
dentro=[t for t in objetivos if OBJ<=t<OBJ+0x100]
print("  objetivos dentro de [escritor, escritor+0x100):", [hex(x) for x in sorted(dentro)] or "NINGUNO")
print("  objetivos en la pagina del escritor 0x%x:" % (OBJ & ~0xFFF),
      len([t for t in objetivos if (OBJ & ~0xFFF) <= t < (OBJ & ~0xFFF)+0x1000]))
print()
print("=== APUNTA ALGUN PUNTERO AL CUERPO DEL ANILLO? ===")
en_anillo=[t for t in objetivos if RING<=t<RING+0x18000]
print("  objetivos dentro del anillo:", len(en_anillo), [hex(x) for x in sorted(en_anillo)[:8]])
