#!/bin/bash

echo "🔒 Installer for Secure Architecture Sandbox Testing Environment"
echo "================================================================="
echo "Mr Pap 2026"

pip install -r requirements.txt
curl -sS https://dl.yarnpkg.com/debian/pubkey.gpg | gpg --dearmor > /usr/share/keyrings/yarn-archive-keyring.gpg
echo "deb http://deb.debian.org/debian bullseye main contrib non-free" | sudo tee -a /etc/apt/sources.list
apt-get update
apt-get install nmap nikto gobuster dirb whatweb wkhtmltopdf nodejs npm netcat