# Terranet NetOps Toolkit

Herramientas de revisión de redes para operadores ISP independientes. La primera versión se centra en auditoría estática de exportaciones de texto RouterOS, sin conexión a equipos.

## Instalación

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install .
```

## Uso

```bash
terranet-netops audit examples/synthetic.rsc --format table
terranet-netops audit examples/synthetic.rsc --format html > report.html
terranet-netops audit examples/synthetic.rsc --format csv
```

JSON sigue siendo la salida predeterminada. Abre el HTML en tu navegador local; no necesita servidor ni conexión a Internet. Los formatos tabla y HTML forman parte de la versión 0.2.0.

El parámetro `--fail-on-high` retorna código 1 si existe un hallazgo de severidad alta. Una entrada inválida retorna código 2.

## Resumen minimizado

```bash
terranet-netops share-summary examples/synthetic.rsc > summary.json
```

Genera un JSON con conteos por regla y severidad, sin valores de configuración, rutas, nombres, IP, credenciales, inventario ni números de línea. No produce una exportación RSC sanitizada ni restaurable. Los conteos pueden revelar la postura de seguridad; revisa y autoriza su divulgación.

## Alcance y seguridad

No es un intérprete completo ni un evaluador del firewall efectivo. Los hallazgos requieren revisión humana. Un informe sin hallazgos no certifica seguridad. Los conteos representan comandos reconocidos, no equipos reales. Los informes no incluyen valores crudos de configuración, pero pueden revelar la postura de seguridad.

No subas exportaciones reales, credenciales o informes confidenciales a GitHub. Usa datos sintéticos para reportar errores.

Consulta el [README](../README.md) para el catálogo de reglas y el roadmap.
