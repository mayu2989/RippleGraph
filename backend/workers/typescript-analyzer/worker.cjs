'use strict';
// Trusted compiler only. Uploaded source is data, never loaded as a JS module.
const fs = require('node:fs'), path = require('node:path');
const tsPath = process.argv[2];
const ts = require(tsPath);
const input = JSON.parse(fs.readFileSync(0,'utf8'));
const V='/ripple-source/', L=path.dirname(tsPath).replaceAll('\\','/');
const project=new Map(input.files.map(f=>[V+f.path,f.text]));
const files=new Map([...Object.entries(input.configs||{}).map(([p,t])=>[V+p,t]),...Object.entries(input.dependencies||{}).map(([p,t])=>[V+p,t]),...project]);
const packages=Object.entries(input.packages||{}).sort((a,b)=>b[0].length-a[0].length);
const norm=p=>path.posix.normalize(p.replaceAll('\\','/'));
const lib=p=>path.posix.dirname(norm(p))===L && /^lib(?:\.[a-z0-9.]+)?\.d\.ts$/i.test(path.posix.basename(p));
const read=p=>files.get(norm(p)) ?? (lib(p)?ts.sys.readFile(norm(p)):undefined);
const dirs=new Set([V.slice(0,-1),L]);
for(const p of files.keys()) for(let d=path.posix.dirname(p);d.startsWith(V);d=path.posix.dirname(d)) dirs.add(d);
const defaults={target:ts.ScriptTarget.ES2023,module:ts.ModuleKind.ESNext,moduleResolution:ts.ModuleResolutionKind.Bundler,jsx:ts.JsxEmit.ReactJSX,allowJs:true,checkJs:true,noEmit:true,strict:true,skipLibCheck:true,types:[],moduleDetection:ts.ModuleDetectionKind.Force,allowImportingTsExtensions:true};
const host={getSourceFile:(p,lv)=>{const t=read(p);return t===undefined?undefined:ts.createSourceFile(norm(p),t,lv,true);},getDefaultLibFileName:o=>L+'/'+ts.getDefaultLibFileName(o),writeFile:()=>{throw Error('emit forbidden')},getCurrentDirectory:()=>V.slice(0,-1),getDirectories:p=>entries(p).directories.map(d=>norm(p+'/'+d)),fileExists:p=>read(p)!==undefined,readFile:read,directoryExists:p=>dirs.has(norm(p)),getCanonicalFileName:p=>norm(p),useCaseSensitiveFileNames:()=>true,getNewLine:()=> '\n',realpath:norm};
function entries(p){p=norm(p);const directories=[],names=[];for(const d of dirs)if(d!==p&&path.posix.dirname(d)===p)directories.push(path.posix.basename(d));for(const f of files.keys())if(path.posix.dirname(f)===p)names.push(path.posix.basename(f));return {directories,files:names};}
const results={}, configurations=[],config_diagnostics=[];
function run(rootNames,options,label,selected){
const program=ts.createProgram(rootNames,options,host), checker=program.getTypeChecker();
const localResults={}, nodeKeys=new Map(), symbolNames=new Map(),symbolKinds=new Map();
if(input.configured){const ds=[...program.getOptionsDiagnostics(),...program.getGlobalDiagnostics()].filter(d=>d.category===ts.DiagnosticCategory.Error);for(const d of ds)config_diagnostics.push({config:label,code:d.code});}

const validName=s=>typeof s==='string' && /^[\p{L}\p{N}_$#]+$/u.test(s)&&s.length<=180;
const nameOf=n=>n&&n.name&&(ts.isIdentifier(n.name)||ts.isPrivateIdentifier(n.name))&&validName(n.name.text)?n.name.text:null;
function kind(n){if(ts.isExportAssignment(n)&&!n.isExportEquals&&ts.isCallExpression(n.expression))return 'variable';if(ts.isFunctionDeclaration(n))return 'function';if(ts.isMethodDeclaration(n)||ts.isMethodSignature(n)||ts.isGetAccessorDeclaration(n)||ts.isSetAccessorDeclaration(n))return 'method';if(ts.isClassDeclaration(n))return 'class';if(ts.isInterfaceDeclaration(n))return 'interface';if(ts.isTypeAliasDeclaration(n))return 'type';if(ts.isEnumDeclaration(n))return 'enum';if(ts.isPropertyDeclaration(n)||ts.isPropertySignature(n))return 'field';if(ts.isVariableDeclaration(n)||ts.isPropertyAssignment(n))return n.initializer&&(ts.isArrowFunction(n.initializer)||ts.isFunctionExpression(n.initializer))?'function':(ts.isPropertyAssignment(n)?null:'variable');if(ts.isArrowFunction(n)||ts.isFunctionExpression(n))return 'function';if(ts.isConstructorDeclaration(n))return 'constructor';return null;}
function coords(n,sf){const start=n.getStart(sf),end=n.getEnd(),a=sf.getLineAndCharacterOfPosition(start),b=sf.getLineAndCharacterOfPosition(end);return {start,end,line:a.line+1,column:Buffer.byteLength(sf.text.slice(sf.getPositionOfLineAndCharacter(a.line,0),start),'utf8')+1,end_line:b.line+1};}
function walk(n,cb){cb(n);ts.forEachChild(n,c=>walk(c,cb));}
const sources=program.getSourceFiles().filter(sf=>project.has(sf.fileName));
for(const sf of sources){const rel=sf.fileName.slice(V.length), syn=program.getSyntacticDiagnostics(sf), ds=[...syn,...program.getSemanticDiagnostics(sf)].filter(d=>d.category===ts.DiagnosticCategory.Error);const diagnostics=ds.map(d=>({code:d.code,start:d.start??0,length:d.length??0}));const r=localResults[rel]={status:syn.length?'parse_error':ds.length?'partial':'parsed',diagnostics,symbols:[],refs:[]};if(syn.length)continue;
walk(sf,n=>{if(nodeKeys.has(n))return;const k=kind(n),name=nameOf(n)||(ts.isExportAssignment(n)?'default':ts.isConstructorDeclaration(n)?'constructor':(ts.isArrowFunction(n)||ts.isFunctionExpression(n)?'<callback>':null));if(!k||!name)return;const c=coords(n,sf),key=rel+':'+c.start+':'+c.end+':'+k;let p=n.parent,owner=null;while(p){if(nodeKeys.has(p)){owner=nodeKeys.get(p);break;}p=p.parent;}const q=(owner?symbolNames.get(owner)+'.':'')+name;nodeKeys.set(n,key);symbolNames.set(key,q);symbolKinds.set(key,k);if(n.initializer&&(ts.isArrowFunction(n.initializer)||ts.isFunctionExpression(n.initializer)))nodeKeys.set(n.initializer,key);const body=['function','method','constructor'].includes(k)?{has_implementation:!sf.isDeclarationFile&&Boolean(n.body||n.initializer?.body)}:{};r.symbols.push({key,owner,kind:k,name,q,...body,...c});});}
function declTarget(d){if(!d)return null;if(nodeKeys.has(d))return nodeKeys.get(d);return null;}
function unionMemberDisagrees(callee){
    while(ts.isParenthesizedExpression(callee)||ts.isNonNullExpression(callee))callee=callee.expression;
    const name=ts.isPropertyAccessExpression(callee)?callee.name.text:
        ts.isElementAccessExpression(callee)&&ts.isStringLiteral(callee.argumentExpression)?callee.argumentExpression.text:null;
    if(name===null)return false;
    const type=checker.getTypeAtLocation(callee.expression);
    if(!type.isUnion())return false;
    const variants=type.types.filter(part=>!(callee.questionDotToken && part.flags & (ts.TypeFlags.Null|ts.TypeFlags.Undefined)));
    let known;
    for(const variant of variants){
        const ds=checker.getPropertyOfType(variant,name)?.declarations??[];
        if(!ds.length)return true;
        if(!known)known=new Set(ds);
        else if(ds.length!==known.size||ds.some(item=>!known.has(item)))return true;
    }
    return false;
}
// A synthesized signature for a union may point to one arbitrary constituent.
// Require identical signature declaration sets, rather than comparing names or
// assuming that a structurally compatible signature identifies an implementation.
function unionCallableDisagrees(callee,kind){
    const type=checker.getTypeAtLocation(callee);
    if(!type.isUnion())return false;
    const sigKind=kind==='CONSTRUCT'?ts.SignatureKind.Construct:ts.SignatureKind.Call;
    let known;
    for(const variant of type.types){
        const signatures=checker.getSignaturesOfType(variant,sigKind);
        const declarations=signatures.map(sig=>sig.getDeclaration());
        if(!declarations.length||declarations.some(d=>!d))return true;
        const ds=new Set(declarations);
        if(!known)known=ds;
        else if(ds.size!==known.size||[...ds].some(d=>!known.has(d)))return true;
    }
    return false;
}
function caller(n){for(let p=n.parent;p;p=p.parent)if(nodeKeys.has(p)&&['function','method','constructor'].includes(symbolKinds.get(nodeKeys.get(p))))return nodeKeys.get(p);return null;}
function spelling(e){if(ts.isIdentifier(e)||ts.isPrivateIdentifier(e))return validName(e.text)?e.text:'<expression>';if(ts.isPropertyAccessExpression(e))return validName(e.name.text)?e.name.text:'<expression>';return '<expression>';}
for(const sf of sources){const rel=sf.fileName.slice(V.length),r=localResults[rel];if(r.status==='parse_error')continue;
walk(sf,n=>{let e,k,decl=null; if(ts.isCallExpression(n)||ts.isNewExpression(n)){e=n.expression;k=ts.isNewExpression(n)?'CONSTRUCT':'CALL';const sig=checker.getResolvedSignature(n);decl=sig?.getDeclaration();}else if(ts.isJsxOpeningElement(n)||ts.isJsxSelfClosingElement(n)){e=n.tagName;if(ts.isIdentifier(e)&&/^[a-z]/.test(e.text))return;k='JSX_COMPONENT';let sym=checker.getSymbolAtLocation(e);if(sym&&(sym.flags&ts.SymbolFlags.Alias))sym=checker.getAliasedSymbol(sym);const ds=sym?.declarations??[];if(ds.length===1)decl=ds[0];}else if(ts.isImportSpecifier(n)||ts.isImportClause(n)&&n.name){e=n.name;k='IMPORT';let sym=checker.getSymbolAtLocation(e);if(sym&&(sym.flags&ts.SymbolFlags.Alias))sym=checker.getAliasedSymbol(sym);const ds=sym?.declarations??[];if(ds.length===1)decl=ds[0];}else return;
const c=coords(k==='JSX_COMPONENT'?e:n,sf);let artifact=null,status='UNRESOLVED',ownership='UNKNOWN',target=null,q=null,reason='no_unambiguous_compiler_declaration';
// Tag identity links to a unique declaration independently of JSX runtime provisioning and prop validity.
const localJsxTag=k==='JSX_COMPONENT'&&declTarget(decl)!==null;
const overlap=r.diagnostics.some(d=>!(localJsxTag&&d.code===2875)&&d.start<c.end&&d.start+Math.max(d.length,1)>c.start);
// A recovered signature from an invalid invocation is not accepted.
const invocation=k==='CALL'||k==='CONSTRUCT';
if(overlap)reason='compiler_diagnostic_overlaps_reference';else if(invocation&&(checker.getTypeAtLocation(e).flags & (ts.TypeFlags.Any|ts.TypeFlags.Unknown)))reason='dynamic_or_unknown_callee_type';else if(invocation&&unionMemberDisagrees(e))reason='distinct_union_receiver_member_declarations';else if(invocation&&unionCallableDisagrees(e,k))reason='distinct_union_callable_declarations';else if(decl){const t=declTarget(decl),df=decl.getSourceFile();if(t){status='STATIC_RESOLVED';ownership='PROJECT';target=t;q=symbolNames.get(t);reason=null;}else if(lib(df.fileName)){status='EXTERNAL';ownership='STANDARD_LIBRARY';const nm=nameOf(decl);let parent=decl.parent;const owner=nameOf(parent);q=nm?(owner?owner+'.':'')+nm:null;reason=null;}else {const pkg=packages.find(([p])=>df.fileName.startsWith(V+p+'/'));if(pkg){const [p,meta]=pkg;const nm=nameOf(decl)||spelling(e),owner=nameOf(decl.parent);status='EXTERNAL';ownership='EXTERNAL';q=meta.name+':'+(owner?owner+'.':'')+nm;reason=null;artifact={...meta,declaration:df.fileName.slice(V.length)};}else if(input.configured&&project.has(df.fileName)&&(ts.isFunctionTypeNode(decl)||ts.isCallSignatureDeclaration(decl)))reason='indirect_callable_contract';else reason='declaration_not_indexed';}}
r.refs.push({kind:k,spelling:spelling(e),caller:caller(n),target,q,status,ownership,reason,artifact,...c});});}
for(const sf of sources)if(!selected.has(sf.fileName))delete localResults[sf.fileName.slice(V.length)];
if(input.architecture){
    const frameworkFacts=require('./architecture.cjs');
    frameworkFacts({ts,checker,sources,project,packages,nodeKeys,symbolKinds,coords,walk,
        results:localResults,virtualRoot:V,declared:input.framework_packages,
        resolveSource:(name,from)=>program.getSourceFile(ts.resolveModuleName(name,from,options,host).resolvedModule?.resolvedFileName || ''),
        resolutionKnown:!input.framework_custom_config || input.configured && label!=='fallback'});
}
Object.assign(results,localResults);
}
if(!input.configured){run([...project.keys()],defaults,'prototype',new Set(project.keys()));}
else {
const base=V+(input.module_root==='.'?'':input.module_root+'/');
const configHost={useCaseSensitiveFileNames:true,readFile:read,fileExists:host.fileExists,readDirectory:(p,ext,excl,incl,depth)=>ts.matchFiles(p,ext,excl,incl,true,base,depth,entries,norm),getCurrentDirectory:()=>base};
const seen=new Set(),assigned=new Set();
function visit(p){p=norm(p);if(seen.has(p))return;if(seen.size>=12||!p.startsWith(base)||!files.has(p))throw Error('Unsupported config reference');seen.add(p);
const readResult=ts.readConfigFile(p,read);if(readResult.error){config_diagnostics.push({config:p.slice(V.length),code:readResult.error.code});return;}
const c=ts.parseJsonConfigFileContent(readResult.config,configHost,path.posix.dirname(p),undefined,p);
const label=p.slice(V.length);for(const d of c.errors)config_diagnostics.push({config:label,code:d.code});
const names=c.fileNames.filter(x=>project.has(x));const selected=new Set(names.filter(x=>!assigned.has(x)));if(selected.size!==names.length)config_diagnostics.push({config:label,code:'OVERLAPPING_CONFIG_ROOTS'});
if(selected.size){const options={...c.options,noEmit:true,incremental:false,composite:false,tsBuildInfoFile:undefined,plugins:undefined};configurations.push({file:label,files:selected.size,options:{target:options.target,module:options.module,moduleResolution:options.moduleResolution,types:options.types,paths:options.paths,strict:options.strict}});run(names,options,label,selected);for(const n of selected)assigned.add(n);}
for(const ref of c.projectReferences||[]){let q=norm(ref.path);if(!q.endsWith('.json'))q+='/tsconfig.json';visit(q);}}
if(files.has(base+'tsconfig.json'))visit(base+'tsconfig.json');
const rest=[...project.keys()].filter(p=>!assigned.has(p));if(rest.length){configurations.push({file:null,files:rest.length,fallback:true});run(rest,defaults,'fallback',new Set(rest));}
}
process.stdout.write(JSON.stringify({version:ts.version,results,configurations,config_diagnostics}));
