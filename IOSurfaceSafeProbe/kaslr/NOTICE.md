# Codigo de terceros: el resolutor de KASLR de Terminus

`kaslr_slide.c`, `kaslr_slide.h`, `leak.c`, `leak.h` y `kaslr_log.h` estan copiados sin
modificar de Terminus, https://github.com/Revealer-team/Terminus, de `sources/kaslr/`.

Terminus esta bajo GNU GPL 3.0. Este proyecto tambien, de modo que la licencia se mantiene.

Creditos que el propio repositorio da por esta parte:
  - @ecc521, por el resolutor del deslizamiento sobre paginas liberadas.
  - 0xjohnny, htrowii, forcequit y weezerOSINT por el resto de Terminus.

Lo que NO se copia aqui: nada del exploit de ANE ni de la primitiva de lectura y escritura
de kernel. Estos cinco ficheros no dependen de ello. Se comprobo con
`grep -rn 'target_profile|ANE|IOKit' sources/kaslr/`, que no devuelve nada: el resolutor solo
incluye cabeceras del sistema mas `kaslr_log.h`, `kaslr_slide.h` y `leak.h`.

`../Resources/kernelcache.lzfse` es la carga util LZFSE del `kernelcache.release.iphone14`
que viene dentro de `iPhone14,3_27.0_24A437_Restore.ipsw`, de Apple. Se extrajo del zip
remoto por peticiones de rango, se desenvolvio del contenedor IM4P (`krnl`,
`KernelManagement_host-514.2.2`) y se guardo tal cual, sin descomprimir. La app la
descomprime al arrancar la sonda. Son 21.123.755 bytes; descomprimida, 67.108.864.
