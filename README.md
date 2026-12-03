# NAS Process Exporter

Simple python script that collect list of running processes on your NAS, in order to expose it to Prometheus.


## config.json

If you have virtual machines running on your NAS, you will have corresponding processes with non relevant names (qemu...)
In the `config.json` file ([example here](config.example.json)), you can define your VM UUID and corresponding names in order to have a better output. 
