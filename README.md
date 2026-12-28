# VOREK Cloud web — cloud.vorek.lat

Nube **personal y privada** de Frailin en la web: los archivos viven en su cuenta
de TeraBox (1 TB) y esta página es la puerta, con el diseño Organic Glass de la
app de escritorio. Sin planes, sin suscripciones, sin pagos.

## Cómo funciona

1. Entras con tu cuenta de VREK. Solo la cuenta propietaria puede pasar:
   el puente seguro lo comprueba en el servidor.
2. Conectas tu sesión de TeraBox pegando tu `ndus` (F12 → Aplicación → Cookies
   → terabox.com). Viaja cifrado al puente, se usa y se descarta: no se guarda
   en la página, ni en la base de datos, ni en ningún archivo. Al cerrar la
   pestaña se olvida y hay que pegarlo otra vez.
3. Exploras, buscas, subes (arrastrando o con el botón, por partes de 4 MB con
   progreso), descargas, compartes con enlace, renombras, mueves, copias,
   eliminas y vacías la papelera. Vista previa de fotos, vídeos, audio, PDF y texto, y descarga real: todo pasa
   por el puente de transmisión (el enlace crudo de TeraBox exige su cookie y
   viene como adjunto, así que el navegador ni lo veía ni lo bajaba). El puente
   crea un enlace temporal cifrado que caduca en horas, sirve el tipo correcto,
   el nombre con acentos y rangos HTTP para adelantar el vídeo.

## Piezas

- `index.html` / `404.html` — la app web completa (este repo, GitHub Pages).
- Puente seguro: Edge Function `vorek-cloud` en el proyecto Supabase de VREK
  (solo cuenta propietaria por POST; ver/descargar va con enlace temporal
  cifrado porque el navegador no puede mandar cabeceras en `<video>`/`<img>`;
  CORS solo cloud.vorek.lat).
  El código fuente del puente se guarda en el workspace, no en este repo público.
- DNS: Cloudflare, CNAME `cloud` → `frailin4k.github.io` sin proxy.

## Límites honestos

- TeraBox no tiene API oficial: se usa su API interna web con tu sesión.
  Si TeraBox cambia algo, puede fallar hasta ajustarlo.
- Cuenta gratis: archivos de hasta 4 GB y descarga que puede ir lenta.
  No es la única copia de lo importante.
- Sin conectar hay modo demo claramente marcado, con archivos de ejemplo.
