// Esempio minimo: node esempio.js  →  http://localhost:3000
// Prova (dal server stesso, non dal tuo telefono/PC: vedi README "Come provarlo senza bloccarti"):
//   curl -s -o /dev/null -w '%{http_code}\n' -H 'x-forwarded-for: 198.51.100.9' -A 'GPTBot/1.2' http://localhost:3000/
import http from 'node:http';
import { createGuard } from './guard.js';

const guard = createGuard({ dataDir: './data/guard', alwaysOpen: ['/contatti.html'], baitKb: 0 });

http.createServer((req, res) => {
  guard.middleware(req, res, () => {
    if (req.url === '/antibot/stato') { // in un sito vero: solo per l'amministratore
      res.setHeader('content-type', 'application/json');
      return res.end(JSON.stringify(guard.info(), null, 2));
    }
    res.setHeader('content-type', 'text/html; charset=utf-8');
    res.end('<!doctype html><title>ok</title><h1>Ciao, persona!</h1>');
  });
}).listen(3000, () => console.log('http://localhost:3000'));

// Con Express:
//   const app = express();
//   app.set('trust proxy', true);
//   app.use(guard.middleware);   // prima di tutto il resto
