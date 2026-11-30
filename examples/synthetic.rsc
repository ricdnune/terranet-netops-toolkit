# Synthetic training fixture. Not a production configuration.
/ip service
set telnet disabled=no
set ftp disabled=yes
set winbox address=0.0.0.0/0
/ip dns
set allow-remote-requests=yes
/ip firewall filter
add chain=input action=accept comment="demo broad accept"
add chain=input action=accept protocol=icmp
/ip socks
set enabled=yes
/tool bandwidth-server
set enabled=yes authenticate=no
/ip ssh
set strong-crypto=no
/interface ethernet
set ether1 comment="synthetic"
