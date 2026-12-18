user-cert.pub:
        Type: ecdsa-sha2-nistp256-cert-v01@openssh.com user certificate
        Public key: ECDSA-CERT SHA256:PORz0HGwm5Ix5hS4JU4DSNleqn2QESPEV7IJMGo+aFM
        Signing CA: ED25519 SHA256:ZKKrQd2gUmX9c0nMWg9+BLQ3oD9BK81UI3Cwrassank (using ssh-ed25519)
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
