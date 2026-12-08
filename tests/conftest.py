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
