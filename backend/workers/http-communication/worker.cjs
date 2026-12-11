// Syntax-only extraction from exact compiler-bound call spans; never execute uploaded code.
const fs=require('fs'); const ts=require(process.argv[2]);
const input=JSON.parse(fs.readFileSync(0,'utf8')); const results=[];
const verbs=new Set(['GET','POST','PUT','PATCH','DELETE','HEAD','OPTIONS']);
function pathOf(n){
 let pieces=[];
 if(ts.isStringLiteral(n)||ts.isNoSubstitutionTemplateLiteral(n)) pieces=[n.text];
 else if(ts.isTemplateExpression(n)){pieces=[n.head.text]; for(const s of n.templateSpans){pieces.push(null,s.literal.text);}}
 else throw Error('unsupported_url_expression');
 let path='',query=false;
 for(const part of pieces){if(part===null){if(!query)path+='{}';continue;}
  if(query)continue; const i=part.indexOf('?');const literal=i<0?part:part.slice(0,i);if(/[{}]/.test(literal))throw Error('literal_braces_in_path');path+=literal;if(i>=0)query=true;
 }
 if(!path.startsWith('/')||path.startsWith('//'))throw Error('non_relative_or_external_url');
 if(path.length>512||path.includes('//')||path.split('/').slice(1).some(s=>s!==''&&s!=='{}'&&(!/^[A-Za-z0-9_~.-]+$/.test(s)||s==='.'||s==='..')))throw Error('unsupported_path_segment');
 return {path,query_present:query,dynamic_segments:path.split('/').filter(s=>s==='{}').length};
}
function methodOf(n,def){if(!n)return def;if(!ts.isObjectLiteralExpression(n))throw Error('unsupported_options_expression');let method=def;const seen=new Set();for(const p of n.properties){if(!ts.isPropertyAssignment(p)||!(ts.isIdentifier(p.name)||ts.isStringLiteral(p.name)))throw Error('unsupported_options_property');const k=p.name.text;if(seen.has(k))throw Error('duplicate_options_property');seen.add(k);if(k==='method'){if(!ts.isStringLiteral(p.initializer)||!verbs.has(p.initializer.text))throw Error('unsupported_http_method');method=p.initializer.text;}}return method;}
for(const f of input.files){const sf=ts.createSourceFile(f.path,f.text,ts.ScriptTarget.Latest,true);const wanted=new Map(f.calls.map(c=>[c.start+':'+c.end,c]));const found=new Set();
 function visit(n){if(ts.isCallExpression(n)){const k=n.getStart(sf)+':'+n.getEnd();const c=wanted.get(k);if(c){found.add(k);try{if(sf.parseDiagnostics.length)throw Error('syntax_diagnostics');if(n.questionDotToken||n.arguments.length<1||n.arguments.length>2||n.arguments.some(a=>ts.isSpreadElement(a)))throw Error('unsupported_call_shape');results.push({id:c.id,...pathOf(n.arguments[0]),method:methodOf(n.arguments[1],c.default_method)});}catch(e){results.push({id:c.id,reason:e.message});}}}ts.forEachChild(n,visit);}
 visit(sf);for(const [k,c] of wanted)if(!found.has(k))results.push({id:c.id,reason:'compiler_span_not_recovered'});
}
process.stdout.write(JSON.stringify(results));
