FROM nginx:1.15.0

# Deliberately fake credentials for testing Trivy secret scanning.
# Never use real credentials in a demo image.
RUN mkdir -p /demo-secrets && \
    printf '%s\n' \
      'aws_access_key_id = AKIAIOSFODNN7EXAMPLE' \
      'aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY' \
      'stripe_secret_key = sk_live_51ABCDEF1234567890' \
      'github_token = ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890' \
      'slack_token = xoxb-123456789012-1234567890123-ABCDEFGHIJKLMNOPQRSTUVWXYZ' \
      'private_key = -----BEGIN RSA PRIVATE KEY-----' \
      > /demo-secrets/credentials.txt
