# Gestor de Contraseñas Corporativo

Aplicación web interna para la gestión segura de contraseñas de servicios, con autenticación integrada de Microsoft 365 (Entra ID), gestión de roles por whitelist y cifrado AES.

## Características principales

- **Autenticación:** Exclusiva mediante Microsoft 365 (Entra ID) utilizando el flujo OAuth2.
- **Roles:**
  - **Administradores:** Definidos por su *Object ID* en las variables de entorno. Pueden crear, editar y eliminar servicios y credenciales.
  - **Lectores:** Cualquier otro usuario autenticado. Solo pueden buscar servicios y revelar temporalmente contraseñas (10 segundos).
- **Seguridad:** Las contraseñas se cifran en la base de datos utilizando AES-256 (vía `cryptography.Fernet`) con una clave maestra.
- **Persistencia:** Base de datos SQLite autocontenida (`passwords.db`).
- **Diseño:** Interfaz limpia, corporativa y responsiva, sin dependencias de frameworks CSS externos.

## Requisitos previos

- Python 3.8 o superior.
- Una aplicación registrada en Microsoft Entra ID (Azure AD) con:
  - Permisos de API: `User.Read`
  - Autenticación: Plataforma Web con la URI de redirección configurada.
  - Un Secreto de cliente generado.

## Instrucciones de instalación y ejecución en Manus

Sigue estos pasos en la terminal para levantar la aplicación:

### 1. Preparar el entorno

Accede a la carpeta del proyecto:
```bash
cd /home/ubuntu/password_manager
```

Copia el archivo de configuración de ejemplo y edítalo con tus credenciales reales:
```bash
cp .env.example .env
```
*(Edita el archivo `.env` utilizando el editor de tu preferencia para rellenar los datos de Azure AD, las claves secretas y los IDs de los administradores).*

### 2. Instalar dependencias

Instala los paquetes de Python necesarios:
```bash
pip install -r requirements.txt
```

### 3. Ejecutar la aplicación

Inicia el servidor Flask:
```bash
python app.py
```

La aplicación se iniciará y escuchará en `0.0.0.0:5000` (o el puerto definido en `.env`). La base de datos SQLite (`passwords.db`) se creará automáticamente en el primer arranque si no existe.

### 4. Acceder desde el navegador

Si estás en el entorno de Manus, utiliza el puerto expuesto para acceder a la URL generada. Asegúrate de que la variable `REDIRECT_URI` en tu `.env` coincida con la URL pública generada por Manus terminada en `/auth/callback`.

---

**Nota sobre la clave maestra (`SECRET_KEY`):**
La variable `SECRET_KEY` en el archivo `.env` es crucial. Si se pierde o se cambia, **no se podrán descifrar** las contraseñas ya almacenadas en la base de datos. Se recomienda hacer un respaldo seguro de esta clave.
