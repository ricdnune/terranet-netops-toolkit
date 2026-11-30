# Guía en español

Terranet NetOps Toolkit es una herramienta local de auditoría preliminar de exportaciones de texto RouterOS. No se conecta a los equipos ni modifica configuraciones. Instala con `python -m pip install .` y ejecuta `terranet-netops audit examples/synthetic.rsc`. Para CSV añade `--format csv`. Los hallazgos son heurísticos; verifica manualmente el contexto, las reglas de firewall y el estado real. No publiques exportaciones productivas. El informe no incluye valores originales, pero puede revelar riesgos. El soporte Huawei, Zabbix y Proxmox es parte de la hoja de ruta.
