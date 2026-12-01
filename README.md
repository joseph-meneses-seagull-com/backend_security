# 🔐 Security Backend (FastAPI + SQLAlchemy + JWT + OAuth2)

Este es un backend moderno en FastAPI que implementa autenticación segura con JWT, validaciones robustas, subida de imagen de perfil, y estructura escalable.

---

## 🧱 Estructura del Proyecto

```
src/
├── config/              # Configuración general y .env
├── middleware/          # Middlewares globales (errores, sesiones)
├── models/              # Modelos SQLAlchemy generados por tabla
├── routes/              # Endpoints organizados por versión
├── schema/              # Pydantic Schemas (requests, responses)
├── security/            # JWT, auth y dependencias de seguridad
├── services/            # Lógica de negocio
├── utils/               # Validaciones, logs, generadores, etc.
app.py                   # Punto de entrada de FastAPI
```

---

## ⚙️ Requisitos

```bash
pip install -r requirements.txt
```

---

## 🗄️ Generar modelos por tabla automáticamente

1. Instala los paquetes necesarios:

```bash
pip install sqlacodegen pymysql
```

2. Genera todos los modelos en un solo archivo:

```bash
sqlacodegen mysql+pymysql://<usuario>:<contraseña>@<host>/<nombre_db> --outfile all_models.py
```

Ejemplo:

```bash
sqlacodegen mysql+pymysql://root:root@localhost/dbsecurity --outfile all_models.py
```

3. Divide los modelos en archivos individuales por tabla:

```bash
python split_models.py
```

Esto generará un archivo por tabla dentro de `src/models/` con nombres como `user_model.py`, `session_model.py`, etc.

---

## 🔐 Funcionalidades

- Registro de usuarios con validación de correo, teléfono y contraseña segura
- Login seguro con JWT + OAuth2
- Middleware para sesiones vía Cookie
- Edición de perfil con subida de imagen (almacenada como `LONGBLOB`)
- Acceso restringido a la imagen de perfil (solo el usuario puede acceder)
- Validación contra correos temporales desde un archivo `invalid_email_domains.txt`
- Manejo global de errores con logs coloreados

---

## 🔎 Swagger UI

La documentación automática está disponible en:

```
http://localhost:8000/docs
```

---

## 🚀 Ejecutar el servidor

```bash
uvicorn app:app --reload --port 8000
```

---

## 🧪 Tests y seguridad

- El sistema restringe acceso a recursos sensibles como fotos y datos personales
- Se valida que los uploads no contengan archivos maliciosos
- La API impide ataques de directory traversal o SQL Injection

## Escaneo automatico de Product X Release 1.0

El [workflow de seguridad](.github/workflows/security-scan.yml) se ejecuta con
cada **push a cualquier rama** de este fork. No necesita dispatch ni otra API
para iniciarlo. No modifica la aplicacion ni requiere sus secretos de base de datos.

### Configuracion inicial en GitHub

En **Settings > Secrets and variables > Actions**, configura estos **Repository secrets**:

| Secret | Valor |
|---|---|
| `SNYK_TOKEN` | Token con acceso a Snyk Code. Trivy no necesita este token. |
| `DEFECTDOJO_URL` | URL base HTTPS de tu DefectDojo, sin `/api/v2` ni credenciales en la URL. |
| `DEFECTDOJO_TOKEN` | Token API con permisos de lectura del Product Type 23 y creacion de Products, Engagements, Tests e importacion de scans dentro de ese ambito. |

Configura tambien esta **Repository variable**:

| Variable | Valor |
|---|---|
| `SNYK_ORG` | ID o slug de tu organizacion de Snyk; no su nombre visible. |
| `SECURITY_RUNNER` | Opcional: etiqueta de un runner Linux x64 dedicado que tenga Docker y acceso de red a DefectDojo. Sin esta variable se usa `ubuntu-latest`. |

Habilita **Actions** en el fork si GitHub muestra el aviso de workflows
deshabilitados. Snyk Code debe estar habilitado en esa organizacion; las cuotas,
licencias o permisos insuficientes son errores, no escaneos vacios exitosos.
Si DefectDojo solo es accesible desde una red privada, un runner hospedado por
GitHub no podra publicarle resultados: configura un runner dedicado con esa
conectividad y un certificado TLS valido. Nunca deshabilites la validacion TLS.
No necesitas AWS, GCP, credenciales de registry, GitHub App ni secretos de otro
repositorio. No guardes tokens en archivos ni los pegues en logs.

### Cobertura y evidencias

Se ejecutan unicamente los dos lanes del pipeline de releases:

- **Code / Snyk Code (CLI 1.1309.0):** `snyk code test`, con SARIF nativo
  **2.1.0** en `code/test-code.sarif`.
- **Image / Trivy 0.74.0:** primero construye la imagen local con
  `docker build --file Dockerfile.backend_security --tag backend-security:<commit> .`
  y luego ejecuta `trivy image --image-src docker --scanners vuln` sobre esa
  misma imagen, con paquetes del sistema y bibliotecas de aplicacion.
  Conserva el JSON nativo como `image/trivy_raw.json`. Al igual que en el
  pipeline de releases, `trivy convert --format sarif` deriva
  `image/trivy_results.sarif` de ese unico JSON, sin repetir el escaneo.

No hay lanes de IaC, dependencias separado ni Snyk Container. La unica adaptacion
del analisis de imagen es sustituir el pull y el SBOM por la construccion local
y el escaneo directo con Trivy. No se ejecutan consolidacion ni publicacion S3:
el formato de publicacion a DefectDojo sigue siendo SARIF.

No se genera SBOM, no se descarga una imagen de release de un registry y no se
publica la imagen construida. Docker puede descargar la imagen base `FROM`
durante la construccion normal. No se inicia FastAPI ni se conecta a su DB.
El codigo publico se analiza con Snyk; sus resultados se envian al DefectDojo
configurado. No se incorporan acciones privadas ni codigo de otras organizaciones.

Cada lane conserva su **SARIF nativo 2.1.0** y estado/procedencia como artifact
de Actions durante 30 dias. Los resultados no se filtran por severidad.
Snyk Code exit **0/1** significa analisis completado sin/con hallazgos.
Trivy usa exit **0** para un escaneo completado, incluso con vulnerabilidades;
sus errores no se confunden con hallazgos. El JSON y SARIF deben conservar el
mismo numero de observaciones, y la imagen Python requiere deteccion de su
sistema operativo: un analisis incompleto no se publica como limpio.
Este flujo es de recopilacion, **no una puerta de aprobacion
por vulnerabilidades**. Errores de herramienta, construccion, autenticacion,
SARIF ausente/invalido o publicacion dejan el workflow fallido. Los otros lanes
pueden terminar y publicar evidencia parcial, explicitamente marcada.

### Estructura en DefectDojo y reintentos

- **Product Type:** `23`, que debe existir; el workflow no crea ni reasigna tipos.
- **Product:** `Product X Release 1.0`, buscado por nombre exacto y tipo; solo se
  crea si no existe. No modifica ni mueve un Product ajeno.
- **Engagement:** `<owner>/<repo>:1.0 (run <GitHub run ID>)`. Cada push conserva
  evidencia independiente, con repositorio, rama, commit y enlace a Actions.
- **Tests:** exactamente `Source Code: Snyk Code` y `TPL Build: Container Image`,
  con el mismo parser **SARIF** y nombres del pipeline de releases.
  Un reintento del mismo run reutiliza los Tests existentes
  por nombre exacto; no usa reimport ni cierra hallazgos anteriores.

Los reintentos conservan los artifacts de cada intento y usan el mas reciente de
cada lane dentro del mismo run. **Re-run failed jobs** puede reutilizar evidencia
de lanes que ya finalizaron; un estado fallido registrado en un intento mas
reciente nunca se sustituye por uno anterior exitoso. Los Tests ya importados
siguen sin modificarse, aunque
un reintento produzca nuevos resultados; estos quedan en sus artifacts.

Despues de configurar los secretos/variables puedes reejecutar el run fallido
en **Actions > Re-run all jobs**, o hacer otro push a la rama. El primer push sin
configuracion falla expresamente antes de escanear o escribir en DefectDojo.

### Verificacion local del flujo

Los [helpers](.github/security/) usan solo la biblioteca estandar de Python 3.11+.
Sus [tests](.github/security/tests/) simulan scanners y HTTP, sin tokens ni
escrituras en DefectDojo:

```bash
conda run -n security python -m unittest discover -s .github/security/tests -v
```

