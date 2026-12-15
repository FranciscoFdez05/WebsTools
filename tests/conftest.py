"""Fixtures comunes a todos los tests."""

import pytest

import acceso_ajustes


@pytest.fixture(autouse=True)
def almacenPasswordAislado(tmp_path, monkeypatch):
    """Lleva la contrasena elegida desde la web a un directorio temporal.

    Sin esto, una contrasena creada desde la web en data/ajustes/ del clon cambiaria el
    resultado de los tests de Ajustes, y los tests podrian escribir en el data/ real.
    """
    monkeypatch.setattr(acceso_ajustes, "almacen", acceso_ajustes.AlmacenPassword(tmp_path / "ajustes" / "password.json"))
    monkeypatch.setattr(acceso_ajustes, "_codigoConfiguracion", None)


@pytest.fixture(autouse=True)
def limitesAislados(tmp_path, monkeypatch):
    """Lleva los limites guardados desde Ajustes a un directorio temporal y deshace sus cambios.

    Guardar limites escribe en `Config` y en la configuracion de Flask: sin restaurarlos, un
    test que baje la subida maxima cambiaria el resultado de los siguientes.
    """
    import ajustes_limites
    from app import app
    from categories.utilidades import streams_vlc
    from config import Config

    monkeypatch.setattr(ajustes_limites, "almacen", ajustes_limites.AlmacenLimites(tmp_path / "ajustes" / "limites.json"))
    for atributo in {limite.atributo for limite in ajustes_limites.LIMITES} | {"maxContentLength"}:
        monkeypatch.setattr(Config, atributo, getattr(Config, atributo))
    monkeypatch.setitem(app.config, "MAX_CONTENT_LENGTH", app.config["MAX_CONTENT_LENGTH"])
    monkeypatch.setattr(streams_vlc.gestorStreamsVlc, "maxStreams", streams_vlc.gestorStreamsVlc.maxStreams)


@pytest.fixture(autouse=True)
def sandboxSinServidorFork(monkeypatch):
    """Los tests del sandbox usan el proceso nuevo salvo que pidan el servidor de fork.

    Muchos sustituyen el script del proceso aislado (``RUTA_PROCESO_SANDBOX``) para simular
    fallos; con el servidor de fork en Linux ese script no se ejecutaria.
    """
    from config import Config

    monkeypatch.setattr(Config, "sandboxServidorFork", False)


@pytest.fixture(autouse=True)
def clientesTlsAislados(tmp_path, monkeypatch):
    """Lleva la CA y los usuarios con certificado de cliente a un directorio temporal.

    Sin esto, los tests del HTTPS leerian (y al crear usuarios escribirian) data/tls/clientes/
    del clon, y un certificado exigido alli cambiaria el Caddyfile que generan.
    """
    import clientes_tls

    monkeypatch.setattr(clientes_tls, "CLIENTES_DIR", tmp_path / "tls" / "clientes")


@pytest.fixture(autouse=True)
def cuentasAisladas(tmp_path, monkeypatch):
    """Lleva las cuentas de usuario a un directorio temporal.

    Sin esto, un "Exigir inicio de sesion" activado en data/cuentas/ del clon haria que todos
    los tests de rutas recibiesen una redireccion a la pagina de acceso.
    """
    import cuentas

    monkeypatch.setattr(cuentas, "almacen", cuentas.AlmacenCuentas(tmp_path / "cuentas" / "cuentas.json"))


@pytest.fixture(autouse=True)
def modosAislados(tmp_path, monkeypatch):
    """Lleva el estado del modo mantenimiento a un directorio temporal.

    Sin esto, un mantenimiento activado en data/ajustes/ del clon haria que todos los tests de
    rutas recibiesen un 503.
    """
    import modos

    monkeypatch.setattr(modos, "almacen", modos.AlmacenModos(tmp_path / "ajustes" / "modos.json"))
