"""Test-only deterministic Ollama protocol peer; no real model, no external I/O.

Used exclusively for the hosted isolated cohort. Vectors are synthetic and
must not be taken as evidence of semantic quality or live model parity.
"""
from http.server import BaseHTTPRequestHandler, HTTPServer
import hashlib, json, math, re, sys

NAME='qwen3-embedding:0.6b' # synthetic protocol name, not a real model

def vector(text):
    values=[0.0]*1024
    for word in re.findall(r'\w+',text.lower()):
        n=int.from_bytes(hashlib.sha256(word.encode()).digest()[:4],'big')
        values[n%1024]+=1.0
    if not any(values): values[0]=1.0
    norm=math.sqrt(sum(x*x for x in values))
    return [x/norm for x in values]

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass

    def reply(self,obj,status=200):
        raw=json.dumps(obj,separators=(',',':')).encode()
        self.send_response(status);self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)

    def do_GET(self):
        if self.path=='/api/tags':
            self.reply({'models':[{'name':NAME,'model':NAME}]})
        elif self.path=='/api/version':self.reply({'version':'0.40.17'})
        else:self.reply({'error':'fixture route'},404)

    def do_POST(self):
        try:
            size=int(self.headers.get('Content-Length','0'))
            assert 0<size<=262144
            body=json.loads(self.rfile.read(size));assert body.get('model')==NAME
            if self.path=='/api/show':
                return self.reply({'model_info':{'embedding_length':1024},'capabilities':['embedding']})
            assert self.path=='/api/embed'
            inputs=body['input'];inputs=[inputs] if isinstance(inputs,str) else inputs
            assert 0<len(inputs)<=64 and all(isinstance(x,str) and len(x)<=32768 for x in inputs)
            if '--pump' in sys.argv:
                print(json.dumps(body,separators=(',',':')),flush=True)
                result=json.loads(sys.stdin.readline())
                if 'embeddings' not in result:return self.reply({'error':'fixture scope held'},403)
                self.reply(result)
            else:self.reply({'model':NAME,'embeddings':[vector(x) for x in inputs]})
        except (KeyError,TypeError,ValueError,AssertionError):
            self.reply({'error':'fixture syntax'},400)

if __name__=='__main__':
    HTTPServer(('0.0.0.0',11434),Handler).serve_forever()
