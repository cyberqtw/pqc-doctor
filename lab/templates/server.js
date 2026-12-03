const https = require('https');
const fs = require('fs');
const opts = {
  key: fs.readFileSync('/certs/server.key'),
  cert: fs.readFileSync('/certs/server.crt'),
  @INCLUDE@
};
https.createServer(opts, (req, res) => res.end('ok\n')).listen(8443, () => console.log('node', process.version, 'openssl', process.versions.openssl));
