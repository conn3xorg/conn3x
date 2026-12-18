user-cert.pub:
        Type: ecdsa-sha2-nistp256-cert-v01@openssh.com user certificate
        Public key: ECDSA-CERT SHA256:BOBTfDFAVtSENP6eGdwDeZbn9sluVPfCe7fmQbPYx8o
        Signing CA: ED25519 SHA256:TbSb+4AoohpCCT1vrAnjpj9J0a56GtX09sHeoTt9PkA (using ssh-ed25519)
        Key ID: "alice@example.com"
        Serial: 7
        Valid: before 2028-01-01T00:00:00
        Principals: 
                alice
                root
        Critical Options: 
                force-command /usr/bin/id
                source-address 10.0.0.0/8,192.168.1.1
        Extensions: 
                permit-X11-forwarding
                permit-agent-forwarding
                permit-pty
                permit-user-rc
