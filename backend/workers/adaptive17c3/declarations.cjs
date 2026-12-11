'use strict';
// Trusted compiler. Only supplied snapshot bytes and compiler standard libs are visible.
const fs=require('node:fs'), path=require('node:path'), ts=require(process.argv[2]);
const input=JSON.parse(fs.readFileSync(0,'utf8')), V='/rg-source', L=path.dirname(process.argv[2]).replaceAll('\\','/');
const norm=p=>path.posix.normalize(p.replaceAll('\\','/'));
const files=new Map(input.files.map(f=>[V+'/'+f.path,f.text]));
const isLib=p=>path.posix.dirname(norm(p))===L && /^lib(?:\.[a-z0-9.]+)?\.d\.ts$/i.test(path.posix.basename(p));
const read=p=>files.get(norm(p))??(isLib(p)?ts.sys.readFile(norm(p)):undefined);
const dirs=new Set([V,L]);for(const f of files.keys())for(let d=path.posix.dirname(f);d===V||d.startsWith(V+'/');d=path.posix.dirname(d))dirs.add(d);
const host={getSourceFile:(p,lv)=>{const t=read(p);return t===undefined?undefined:ts.createSourceFile(norm(p),t,lv,true)},getDefaultLibFileName:o=>L+'/'+ts.getDefaultLibFileName(o),writeFile:()=>{throw Error('emit forbidden')},getCurrentDirectory:()=>V,getDirectories:p=>[...dirs].filter(d=>path.posix.dirname(d)===norm(p)),fileExists:p=>read(p)!==undefined,readFile:read,directoryExists:p=>dirs.has(norm(p)),getCanonicalFileName:norm,useCaseSensitiveFileNames:()=>true,getNewLine:()=> '\n',realpath:norm};
let configStatus='DEFAULT_SOURCE_PROFILE', opts={target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.ESNext,moduleResolution:ts.ModuleResolutionKind.Bundler,jsx:ts.JsxEmit.Preserve,allowJs:true,checkJs:true,noEmit:true,strict:true,skipLibCheck:true,types:[],allowImportingTsExtensions:true};
if(input.config){const p=V+'/'+input.config, parsed=ts.parseConfigFileTextToJson(p,read(p));
 if(parsed.error || !parsed.config || parsed.config.extends || parsed.config.references){configStatus='UNSUPPORTED_CONFIG';}
 else {const allowed=['baseUrl','paths','module','moduleResolution','target','jsx','esModuleInterop','allowSyntheticDefaultImports','strict','strictNullChecks','resolveJsonModule'];const selected={};for(const k of allowed)if(Object.hasOwn(parsed.config.compilerOptions||{},k))selected[k]=parsed.config.compilerOptions[k];const c=ts.convertCompilerOptionsFromJson(selected,path.posix.dirname(p));if(c.errors.length)configStatus='INVALID_CONFIG';else {opts={...opts,...c.options};if(c.options.module===ts.ModuleKind.CommonJS&&c.options.moduleResolution===undefined)opts.moduleResolution=ts.ModuleResolutionKind.Node10;configStatus='LOCAL_CONFIG_SUBSET';}}
}
const roots=input.sources.map(p=>V+'/'+p), prog=ts.createProgram(roots,opts,host), ck=prog.getTypeChecker();
const local=n=>n&&files.has(n.getSourceFile().fileName)&&roots.includes(n.getSourceFile().fileName);
const fun=n=>n&&(ts.isArrowFunction(n)||ts.isFunctionExpression(n));
function canonical(n){if(fun(n)&&n.parent.initializer===n&&(ts.isPropertyDeclaration(n.parent)||ts.isVariableDeclaration(n.parent)||ts.isPropertyAssignment(n.parent)))return n.parent;return n;}
function decl(n){n=canonical(n);if(!local(n))return null;let kind,name;
 if(ts.isFunctionDeclaration(n)){kind='function';name=n.name?.text;}
 else if(ts.isMethodDeclaration(n)||ts.isMethodSignature(n)){kind='method';name=n.name?.text;}
 else if(ts.isPropertyDeclaration(n)&&fun(n.initializer)){kind='field';name=n.name?.text;}
 else if((ts.isVariableDeclaration(n)||ts.isPropertyAssignment(n))&&fun(n.initializer)){kind='function';name=n.name?.text;}
 else if(fun(n)){kind='function';name='<callback>';}
 else return null;
 if(typeof name!=='string'||!name.length||name.length>180)return null;
 return {...span(n),kind,name,callable_field:kind==='field',body:!!(n.body||n.initializer?.body)};
}
function span(n){const sf=n.getSourceFile(),start=n.getStart(sf),end=n.getEnd(),a=sf.getLineAndCharacterOfPosition(start),b=sf.getLineAndCharacterOfPosition(end);return {file:sf.fileName.slice(V.length+1),line:a.line+1,column:Buffer.byteLength(sf.text.slice(sf.getPositionOfLineAndCharacter(a.line,0),start),'utf8')+1,end_line:b.line+1,end_column:Buffer.byteLength(sf.text.slice(sf.getPositionOfLineAndCharacter(b.line,0),end),'utf8')+1,start_utf16:start,end_utf16:end};}
function owner(n){for(let p=n.parent;p;p=p.parent){if(ts.isFunctionLike(p)){return decl(p);}if(ts.isClassLike(p))return null;}return null;}
function callTarget(n){let e=n.expression;while(ts.isParenthesizedExpression(e)||ts.isNonNullExpression(e))e=e.expression;
 if(!ts.isIdentifier(e)&&!ts.isPropertyAccessExpression(e)&&!(ts.isElementAccessExpression(e)&&ts.isStringLiteral(e.argumentExpression)))return [null,'UNSUPPORTED_CALLEE'];
 if((ts.isPropertyAccessExpression(e)||ts.isElementAccessExpression(e))&&ck.getTypeAtLocation(e.expression).isUnion())return [null,'UNION_RECEIVER'];
 const type=ck.getTypeAtLocation(e);if(type.isUnion()||type.flags&(ts.TypeFlags.Any|ts.TypeFlags.Unknown))return [null,'DYNAMIC_OR_UNION_CALLEE'];
 let sym=ck.getSymbolAtLocation(ts.isPropertyAccessExpression(e)?e.name:ts.isElementAccessExpression(e)?e.argumentExpression:e);
 if(sym?.flags&ts.SymbolFlags.Alias)sym=ck.getAliasedSymbol(sym);
 const ds=sym?.declarations||[];if(ds.length!==1)return [null,ds.length?'MULTIPLE_DECLARATIONS':'NO_DECLARATION'];
 const d=decl(ds[0]);if(!d)return [null,'NONLOCAL_OR_NONCALLABLE'];
 const sig=decl(ck.getResolvedSignature(n)?.getDeclaration());if(sig&&(sig.file!==d.file||sig.start_utf16!==d.start_utf16||sig.end_utf16!==d.end_utf16))return [null,'SIGNATURE_DISAGREEMENT'];
 return [d,'UNIQUE_LOCAL_DECLARATION'];
}
const observations=[], counts={},failed=[];let visited=0;
function walk(n){if(++visited>500000)throw Error('AST budget');if(ts.isCallExpression(n)){const a=owner(n);if(a){const [b,resolution]=callTarget(n);observations.push({site:span(n),owner:a,target:b,resolution});counts[resolution]=(counts[resolution]||0)+1;if(observations.length>20000)throw Error('call budget');}}ts.forEachChild(n,walk);}
for(const p of roots){const sf=prog.getSourceFile(p);if(!sf||prog.getSyntacticDiagnostics(sf).length){failed.push(p.slice(V.length+1));continue;}walk(sf);}
process.stdout.write(JSON.stringify({version:ts.version,config_status:configStatus,observations,counts,failed,visited}));
