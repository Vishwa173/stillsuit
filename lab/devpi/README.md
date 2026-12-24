devpi keeps its state in /var/lib/stillsuit/devpi inside the VM (see lab/up.sh).
pip inside a sandbox: `pip install --index-url http://registry.lab:3141/root/pypi/+simple/ --trusted-host registry.lab <pkg>`
