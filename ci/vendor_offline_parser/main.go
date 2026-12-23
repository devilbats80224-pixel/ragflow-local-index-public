// Synthetic/public-only vendor parser harness, built inside the pinned upstream
// Go module. It contains no user configuration, credentials, document or model.
package main

import (
 "context"
 "crypto/sha1"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "net/http"
 "os"
 "path/filepath"
 "regexp"
 "runtime"
 "strconv"
 "syscall"
 "strings"
 "unicode/utf8"

 "ragflow/internal/ingestion/component/chunker"
 "ragflow/internal/ingestion/component/schema"
 "ragflow/internal/parser/parser"
 "ragflow/internal/tokenizer"
)

const assetURL = "https://openaipublic.blob.core.windows.net/encodings/cl100k_base.tiktoken"
const assetSHA = "223921b76ee99bde995b7ff738513eef100fb51d18c93597a113bcffe865b2a7"
const fixtureModel = "public-synthetic-model"
const maxFixtureBytes = 1000000

type denyNetwork struct{}
func (denyNetwork) RoundTrip(*http.Request) (*http.Response,error) { return nil,errors.New("offline fixture network prohibited") }
func sha(b []byte) string { h:=sha256.Sum256(b);return hex.EncodeToString(h[:]) }
func need(ok bool) { if !ok { panic("public vendor fixture guard") } }
func assetVerified() {
 dir:=os.Getenv("TIKTOKEN_CACHE_DIR");need(filepath.IsAbs(dir))
 key:=sha1.Sum([]byte(assetURL))
 file:=filepath.Join(dir,hex.EncodeToString(key[:]))
 st,err:=os.Lstat(file);need(err==nil&&st.Mode().IsRegular()&&st.Size()>0&&st.Size()<4000000)
 b,err:=os.ReadFile(file);need(err==nil&&sha(b)==assetSHA)
 need(tokenizer.InitCL100KEncoder()==nil)
}

// Match Python ensure_ascii=False canonical JSON string encoding exactly for
// the two stock Ollama request fields. No input text is emitted by this tool.
func quote(s string) string {
 need(utf8.ValidString(s));var b strings.Builder;b.WriteByte('"')
 for _,r:=range s {
  switch r {
  case '"': b.WriteString("\\\"")
  case '\\': b.WriteString("\\\\")
  case '\b': b.WriteString("\\b")
  case '\t': b.WriteString("\\t")
  case '\n': b.WriteString("\\n")
  case '\f': b.WriteString("\\f")
  case '\r': b.WriteString("\\r")
  default: if r < 0x20 { fmt.Fprintf(&b,"\\u%04x",r) } else { b.WriteRune(r) }
  }
 }
 b.WriteByte('"');return b.String()
}
func payloadBytes(model string,texts []string) []byte {
 var b strings.Builder;b.WriteString("{\"input\":[")
 for i,s:=range texts { if i>0 {b.WriteByte(',')}; b.WriteString(quote(s)) }
 b.WriteString("],\"model\":");b.WriteString(quote(model));b.WriteByte('}')
 return []byte(b.String())
}
func payloadHash(model string,texts []string) string { return sha(payloadBytes(model,texts)) }
var tableTags=regexp.MustCompile(`</?(table|td|caption|tr|th)( [^<>]{0,12})?>`)
func clean(s string) string {return strings.TrimSpace(tableTags.ReplaceAllString(s," "))}
type Batch struct {SHA string `json:"payload_sha"`; Count int `json:"input_count"`}
type Result struct {
 Kind string `json:"kind"`
 SourceSHA string `json:"source_sha"`
 Chunks int `json:"chunks"`
 Batches []Batch `json:"batches"`
 HistoricalVerified bool `json:"historical_verified"`
}
func fixtureInput() []byte {
 var b strings.Builder
 for i:=1;i<=32;i++ {
  fmt.Fprintf(&b,"# Public synthetic section %d\n\n",i)
  b.WriteString(strings.Repeat("Token boundaries and source identity are synthetic. ",100))
  b.WriteString("\n\n1. first item\n2. second item\n\n```text\nvalue = -123.45\n```\n\n")
 }
 return []byte(b.String())
}
func run() Result {
 // Hosted CI admits only the built-in public fixture. A future separately
 // approved offline local candidate may be supplied on stdin; only its
 // expected SHA plus an explicit exact counter and declared limit are
 // accepted. No remote service, credentials or model invocation exist.
 syntheticOnly:=len(os.Args)==2&&os.Args[1]=="--synthetic-only"
 syntheticAudit:=len(os.Args)==4&&os.Args[1]=="--synthetic-audit"
 localOnly:=len(os.Args)==6&&os.Args[1]=="--local-candidate"
 localAudit:=len(os.Args)==8&&os.Args[1]=="--local-audit"
 synthetic:=syntheticOnly||syntheticAudit;local:=localOnly||localAudit
 need(synthetic||local)
 var audit *os.File;target:=""
 if syntheticAudit||localAudit {
  target=os.Args[len(os.Args)-2];need(regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(target))
  fd,err:=strconv.Atoi(os.Args[len(os.Args)-1]);need(err==nil&&fd>=3&&fd<=64)
  audit=os.NewFile(uintptr(fd),"exact-matched-payload-private-pipe");need(audit!=nil)
  st,err:=audit.Stat();need(err==nil&&st.Mode()&os.ModeNamedPipe!=0)
  // ModeNamedPipe alone also accepts named FIFOs. On the two supported
  // targets require the OS anonymous-pipe identity, and the trusted local
  // launcher independently creates/owns both ends and passes only its write FD.
  switch runtime.GOOS {
  case "linux":
   link,err:=os.Readlink("/proc/self/fd/"+strconv.Itoa(fd));need(err==nil&&regexp.MustCompile(`^pipe:\[[0-9]+\]$`).MatchString(link))
  case "darwin":
   native,ok:=st.Sys().(*syscall.Stat_t);need(ok&&native.Dev==0&&native.Nlink==0)
  default:need(false)
  }
  defer audit.Close()
 }
 http.DefaultTransport=denyNetwork{};http.DefaultClient=&http.Client{Transport:denyNetwork{}}
 assetVerified()
 content:=fixtureInput();model:=fixtureModel;counterID:="cl100k_base";maxTokens:=512
 if local {
  want:=os.Args[2];need(regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(want))
  model=os.Args[3];counterID=os.Args[4];need(regexp.MustCompile(`^[A-Za-z0-9_:.@/+-]{1,128}$`).MatchString(model)&&regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`).MatchString(counterID))
  var err error;maxTokens,err=strconv.Atoi(os.Args[5]);need(err==nil&&maxTokens>0&&maxTokens<=1048576)
  content,err=io.ReadAll(io.LimitReader(os.Stdin,maxFixtureBytes+1));need(err==nil&&len(content)>0&&len(content)<=maxFixtureBytes&&utf8.Valid(content)&&sha(content)==want)
  // Media resolution differs from a text-only, no-network candidate; refuse
  // rather than silently manufacture a source replacement.
  need(!strings.Contains(string(content),"![")&&!strings.Contains(strings.ToLower(string(content)),"<img")&&!strings.Contains(strings.ToLower(string(content)),"data:image"))
 }
 need(len(content)<=maxFixtureBytes)
 p,err:=parser.NewMarkdownParser(parser.GoMarkdown);need(err==nil);p.FetchRemoteImages=false
 res:=p.ParseWithResult(context.Background(),"fixture.md",content);need(res.Err==nil&&len(res.JSON)>0)
 params:=map[string]any{"chunk_token_size":512,"delimiters":[]string{"\n","!","?",";","。","；","！","？"},"overlapped_percent":0,"children_delimiters":[]string{},"table_context_size":0,"image_context_size":0}
 c,err:=chunker.NewGeneralChunker(params);need(err==nil)
 out,err:=c.Invoke(context.Background(),nil,map[string]any{"name":"fixture.md","file_type":"md","output_format":"json","json":res.JSON});need(err==nil)
 docs,ok,err:=schema.ChunkDocsFromAny(out["chunks"]);need(ok&&err==nil&&len(docs)>0)
 need(tokenizer.CounterExact(counterID))
 counter:=tokenizer.ResolveCounter(counterID);need(counter.Available())
 // Exact counter only; no historical calibrated ratio or cache state guessed.
 limiter:=tokenizer.NewExactLimiter(counter);texts:=[]string{}
 for _,doc:=range docs {
  text:=clean(schema.ContextualText(doc));if text=="" {continue}
  cut,_:=limiter.Trim(text,maxTokens);if strings.TrimSpace(cut)=="" {cut=text}
  texts=append(texts,cut)
 }
 result:=Result{Kind:"public_vendor_synthetic_default_candidate",SourceSHA:sha(content),Chunks:len(docs),HistoricalVerified:false}
 var matched []byte;matches:=0
 for i:=0;i<len(texts);i+=16 {
  end:=i+16;if end>len(texts) {end=len(texts)}
  input:=make([]string,0,end-i)
  for _,x:=range texts[i:end] {input=append(input,counter.TrimToLimit(x,limiter.Limit(maxTokens)))}
  digest:=payloadHash(model,input)
  result.Batches=append(result.Batches,Batch{SHA:digest,Count:len(input)})
  if audit!=nil&&digest==target&&len(input)==16 {
   matches++;matched=payloadBytes(model,input);need(len(matched)<=768000&&sha(matched)==target)
  }
 }
 if synthetic {need(len(result.Batches)>0&&result.Batches[0].Count==16)} else {result.Kind="local_candidate_not_historical"}
 if audit!=nil {
  // Only the single exact target digest/count may cross the inherited anonymous
  // pipe. No source text is printed, written to a regular file or returned on
  // stdout. The local owner must independently enforce network/file-write denial.
  need(matches==1&&len(matched)>0)
  n,err:=audit.Write(matched);need(err==nil&&n==len(matched))
 }
 return result
}
func main(){
 // Fixed, generic failure message. No source or raw exception logs.
 defer func(){if recover()!=nil {fmt.Fprintln(os.Stderr,"vendor synthetic fixture failed: exact parser/chunker/asset/mapping guard");os.Exit(1)}}()
 var dst io.Writer=os.Stdout
 enc:=json.NewEncoder(dst);need(enc.Encode(run())==nil)
}
