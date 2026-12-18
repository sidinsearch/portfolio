// Native HTTP/WS relay; only trusted user activity extends the idle lease.
const http = require('node:http');
const net = require('node:net');
const crypto = require('node:crypto');
const expected = Buffer.from('Basic ' + Buffer.from('opencode:' + process.env.OPENCODE_SERVER_PASSWORD).toString('base64'));
const script = `let sent=0;for(const name of ['pointerdown','keydown','wheel','touchstart'])addEventListener(name,e=>{if(!e.isTrusted||Date.now()-sent<15000)return;sent=Date.now();fetch('/_activity',{method:'POST'}).catch(()=>{});},{passive:true,capture:true});`;
function authed(req) {
  const got = Buffer.from(req.headers.authorization || '');
  return got.length === expected.length && crypto.timingSafeEqual(got, expected);
}
const seen = new Set();
const server = http.createServer((req, res) => {
  const directory = req.headers['x-opencode-directory'] || new URL(req.url, 'http://localhost').searchParams.get('directory');
  if (authed(req) && directory && !seen.has(directory)) {
    const call = http.request({host:'127.0.0.1',port:8767,path:'/_opencode-control/status',method:'POST',headers:{Authorization:'Bearer '+process.env.OPENCODE_CONTROL_SECRET,'X-OpenCode-Action':'observe','X-OpenCode-Directory':directory}},r=>{r.resume();if(r.statusCode===200)seen.add(directory);});
    call.on('error',()=>{});call.end();
  }
  if (req.url === '/_activity' || req.url === '/_idle.js') {
    if (!authed(req)) { res.writeHead(401); return res.end(); }
    if (req.url === '/_idle.js') {res.writeHead(200, {'Content-Type':'text/javascript','Cache-Control':'no-store'});return res.end(script);}
    if (req.method !== 'POST' || !['https://code.sid0x.me', 'https://cyberstorm.tail40b1.ts.net:8443'].includes(req.headers.origin)) {res.writeHead(403);return res.end();}
    const call = http.request({host:'127.0.0.1',port:8767,path:'/_opencode-control/status',method:'POST',headers:{Authorization:'Bearer '+process.env.OPENCODE_CONTROL_SECRET,'X-OpenCode-Action':'activity'}}, r => {r.resume();res.writeHead(r.statusCode);res.end();});
    call.on('error',()=>{res.writeHead(503);res.end();});call.end();return;
  }
  const upstream = http.request({host:'127.0.0.1',port:4096,path:req.url,method:req.method,headers:{...req.headers,'accept-encoding':'identity'}}, r => {
    if ((r.headers['content-type']||'').includes('text/html') && r.statusCode===200) {
      const chunks=[];r.on('data',c=>chunks.push(c));r.on('end',()=>{
        const body=Buffer.from(Buffer.concat(chunks).toString().replace('</head>','<script src="/_idle.js" defer></script></head>'));
        delete r.headers['content-length'];delete r.headers['content-encoding'];delete r.headers.etag;
        res.writeHead(r.statusCode,{...r.headers,'content-length':body.length});res.end(body);
      });
    } else {res.writeHead(r.statusCode,r.headers);r.pipe(res);}
  });
  upstream.on('error',()=>{res.writeHead(503,{'Content-Type':'text/plain'});res.end('OpenCode is asleep. Open it again from the service console.');});
  req.pipe(upstream);
});
server.on('upgrade',(req,socket,head)=>{
  const upstream=net.connect(4096,'127.0.0.1',()=>{
    upstream.write(`${req.method} ${req.url} HTTP/${req.httpVersion}\r\n`+req.rawHeaders.reduce((s,v,i)=>s+v+(i%2?'\r\n':': '),'')+'\r\n');
    if(head.length)upstream.write(head);socket.pipe(upstream).pipe(socket);
  });
  upstream.on('error',()=>socket.destroy());socket.on('error',()=>upstream.destroy());socket.on('close',()=>upstream.destroy());
});
server.listen(4097,'127.0.0.1');
