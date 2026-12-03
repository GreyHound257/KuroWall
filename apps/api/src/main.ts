import http from 'node:http';

const port = Number(process.env.PORT ?? 4000);

const server = http.createServer((req, res) => {
  if (req.url === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: 'ok', service: 'kurowall-core' }));
    return;
  }

  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ message: 'KuroWall Core Control Plane API (scaffold)' }));
});

server.listen(port, () => {
  console.log(`KuroWall Core API listening on port ${port}`);
});
