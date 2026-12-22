// Lightweight per-line lexical guard. It filters structural pattern anchors
// inside ordinary string literals, not an AST, regex-literal or template parser.
export function matchesCodePattern(line,pattern){
  const flags=pattern.flags.includes('g')?pattern.flags:pattern.flags+'g';
  const matches=new RegExp(pattern.source,flags);
  let first=matches.exec(line);
  if(!first)return false;
  const mask=new Uint8Array(line.length+1);
  let quote=null,escaped=false;
  for(let i=0;i<line.length;i++){
    const ch=line[i];
    if(quote!==null){
      if(escaped){escaped=false;continue;}
      if(ch==='\\'){escaped=true;continue;}
      if(ch===quote){quote=null;continue;}
      continue;
    }
    if(ch==="'"||ch==='"'||ch==='\x60'){quote=ch;continue;}
    mask[i]=1;
  }
  if(quote===null)mask[line.length]=1;
  do{
    if(mask[first.index])return true;
    if(!first[0].length)matches.lastIndex++;
  }while((first=matches.exec(line)));
  return false;
}

