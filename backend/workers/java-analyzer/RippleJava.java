import com.sun.source.tree.*;
import com.sun.source.util.*;
import javax.tools.*;
import javax.lang.model.element.*;
import javax.lang.model.type.*;
import javax.lang.model.util.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.io.*;

/** Trusted worker; analyzes staged Java source only. No generate() or build scripts; only an explicitly approved processor when requested. */
public class RippleJava {
    static int emitted=0, outputBytes=0;
    static void row(String... cells) {
        if (Arrays.stream(cells).anyMatch(s->s.length()>4096) || ++emitted>30000) throw new IllegalStateException("worker fact limit");
        String line=String.join("\t", Arrays.stream(cells).map(s -> Base64.getEncoder().encodeToString(s.getBytes(StandardCharsets.UTF_8))).toList());
        outputBytes+=line.length()+1; if(outputBytes>16*1024*1024)throw new IllegalStateException("worker output limit");
        System.out.println(line);
    }
    static String str(Object x) { return x == null ? "" : x.toString(); }
    static boolean good(TypeMirror t, int depth) {
        if (t==null || depth>12 || t.getKind()==TypeKind.ERROR || t.getKind()==TypeKind.OTHER) return false;
        if(t instanceof DeclaredType d) return d.getTypeArguments().stream().allMatch(a->good(a,depth+1));
        if(t instanceof ArrayType a) return good(a.getComponentType(),depth+1);
        if(t instanceof WildcardType w) return (w.getExtendsBound()==null||good(w.getExtendsBound(),depth+1))&&(w.getSuperBound()==null||good(w.getSuperBound(),depth+1));
        if(t instanceof ExecutableType e) return good(e.getReturnType(),depth+1) && e.getParameterTypes().stream().allMatch(a->good(a,depth+1));
        return true;
    }
    public static void main(String[] args) throws Exception {
        Path root=Path.of(args[0]).toAbsolutePath().normalize();
        List<Path> paths;
        try(var s=Files.walk(root)) { paths=s.filter(p->Files.isRegularFile(p)&&p.toString().endsWith(".java")).sorted().toList(); }
        JavaCompiler compiler=ToolProvider.getSystemJavaCompiler();
        if(compiler==null) throw new IllegalStateException("JDK required");
        var diagnostics=new DiagnosticCollector<JavaFileObject>();
        try(var fm=compiler.getStandardFileManager(diagnostics,Locale.ROOT,StandardCharsets.UTF_8)) {
            boolean framework=args.length>2 && args[2].equals("--spring-routes");
            int flagStart=framework?3:2;
            boolean repositories=args.length>flagStart && args[flagStart].equals("--spring-repositories");
            if(repositories)flagStart++;
            boolean schema=args.length>flagStart && args[flagStart].equals("--jpa-schema");
            if(schema)flagStart++;
            boolean generated=args.length>flagStart && args[flagStart].equals("--approved-lombok");
            int jarStart=generated?flagStart+2:flagStart;
            fm.setLocationFromPaths(StandardLocation.CLASS_PATH,Arrays.stream(args).skip(jarStart).map(Path::of).toList());
            fm.setLocationFromPaths(StandardLocation.SOURCE_PATH,List.of());
            fm.setLocationFromPaths(StandardLocation.ANNOTATION_PROCESSOR_PATH,List.of());
            List<String> options=new ArrayList<>(List.of("-proc:none","-implicit:none","-encoding","UTF-8","-Xmaxerrs","10000","-Xmaxwarns","100"));
            if(generated){
                Path processor=Path.of(args[flagStart+1]).toAbsolutePath().normalize();
                if(!Arrays.stream(args).skip(jarStart).map(Path::of).map(x->x.toAbsolutePath().normalize()).toList().contains(processor))throw new IllegalArgumentException("processor not on staged classpath");
                fm.setLocationFromPaths(StandardLocation.ANNOTATION_PROCESSOR_PATH,List.of(processor));
                fm.setLocationFromPaths(StandardLocation.CLASS_OUTPUT,List.of(Files.createTempDirectory(root.getParent(),"class-out-")));
                fm.setLocationFromPaths(StandardLocation.SOURCE_OUTPUT,List.of(Files.createTempDirectory(root.getParent(),"source-out-")));
                options.remove("-proc:none"); options.addAll(List.of("-processor","lombok.launch.AnnotationProcessorHider$AnnotationProcessor"));
            }
            if(args.length>1&&!args[1].isEmpty()){options.add("--release");options.add(args[1]);}
            JavacTask task=(JavacTask)compiler.getTask(new StringWriter(),fm,diagnostics,options,null,fm.getJavaFileObjectsFromPaths(paths));
            List<CompilationUnitTree> units=new ArrayList<>(); task.parse().forEach(units::add);
            Set<String> parseBad=new HashSet<>();
            for(var d:diagnostics.getDiagnostics()) if(d.getKind()==Diagnostic.Kind.ERROR && d.getSource()!=null) parseBad.add(rel(root,d.getSource()));
            // Keep original AST identity and locations before any compiler/processor transformations.
            Set<Tree> original=Collections.newSetFromMap(new IdentityHashMap<>());
            Map<Tree,long[]> positions=new IdentityHashMap<>();
            Trees parsedTrees=Trees.instance(task);
            for(var u:units)new TreeScanner<Void,Void>(){
                @Override public Void scan(Tree t,Void p){if(t!=null){original.add(t);positions.put(t,new long[]{parsedTrees.getSourcePositions().getStartPosition(u,t),parsedTrees.getSourcePositions().getEndPosition(u,t)});}return super.scan(t,p);}
            }.scan(u,null);
            task.analyze();
            Trees trees=Trees.instance(task); Elements els=task.getElements(); Types types=task.getTypes();
            Map<String,List<Long>> errors=new HashMap<>(); Map<String,Map<String,Integer>> codes=new HashMap<>(); Map<String,List<Diagnostic<? extends JavaFileObject>>> sites=new HashMap<>(); boolean globalError=false;
            for(var d:diagnostics.getDiagnostics()) if(d.getKind()==Diagnostic.Kind.ERROR){
                if(d.getSource()==null || d.getPosition()<0 || d.getCode().contains("duplicate.class") || d.getCode().contains("already.defined")) globalError=true;
                if(d.getSource()!=null && d.getPosition()>=0){String f=rel(root,d.getSource()); errors.computeIfAbsent(f,k->new ArrayList<>()).add(d.getPosition()); codes.computeIfAbsent(f,k->new TreeMap<>()).merge(d.getCode(),1,Integer::sum); sites.computeIfAbsent(f,k->new ArrayList<>()).add(d); }
            }
            // If error diagnostics hit the cap, we cannot know which subsequent sites are invalid.
            if(errors.values().stream().mapToInt(List::size).sum()>=10000) globalError=true;
            Map<Element,String> ids=new HashMap<>(); Map<String,Integer> declarationKeys=new HashMap<>();
            List<Decl> declarations=new ArrayList<>();
            for(var unit:units){
                String file=rel(root,unit.getSourceFile());
                row("FILE",file,parseBad.contains(file)?"parse_error":(globalError||errors.containsKey(file)?"partial":"parsed"),str(errors.getOrDefault(file,List.of()).size()));
                for(var entry:codes.getOrDefault(file,Map.of()).entrySet())row("DIAG",file,entry.getKey(),str(entry.getValue()));
                // Safe diagnostic codes and locations, without messages or source snippets.
                if(generated)for(var d:sites.getOrDefault(file,List.of()))row("DIAG_SITE",file,d.getCode(),str(d.getLineNumber()),str(d.getColumnNumber()));
                if(parseBad.contains(file)) continue;
                new Scan(unit,root,trees,els,types,ids,errors,globalError){
                    @Override void declare(Tree t,String kind,String name){
                        Element el=trees.getElement(getCurrentPath()); if(el==null||name.isEmpty())return;
                        boolean added=!original.contains(t);
                        if(added&&!generated)return;
                        Tree anchor=t;
                        if(added){
                            // Generated members have no handwritten declaration. Anchor only to an original enclosing class.
                            anchor=null;
                            for(TreePath p=getCurrentPath().getParentPath();p!=null;p=p.getParentPath())if(p.getLeaf() instanceof ClassTree&&original.contains(p.getLeaf())&&real(p.getLeaf())){anchor=p.getLeaf();break;}
                            if(anchor==null||!good(el.asType(),0))return;
                        }else if(!real(t))return;
                        String key=file+":"+start(anchor)+":"+end(anchor)+":"+kind+":"+name+(added?":"+qualified(el)+":"+signature(el):"");
                        Element owner=el.getEnclosingElement();
                        String q=qualified(el), sig=signature(el), typ=good(el.asType(),0)?str(el.asType()):"";
                        String canonical=kind+":"+q+":"+sig;
                        if(!q.isEmpty()&&good(el.asType(),0))declarationKeys.merge(canonical,1,Integer::sum);
                        declarations.add(new Decl(el,owner,key,kind,name,q,sig,typ,file,line(anchor),col(anchor),endLine(anchor),canonical,added?"GENERATED":"HANDWRITTEN"));
                        ids.put(el,key);
                    }
                }.scan(unit,null);
            }
            // Record accessors are implicit compiler members even with processors disabled.
            // Elements supplies the exact accessor, including an explicitly written override.
            // Never fabricate a method from a component name.
            for(var d:List.copyOf(declarations)) if(d.el instanceof TypeElement record && record.getKind()==ElementKind.RECORD){
                for(var component:record.getRecordComponents()){
                    ExecutableElement accessor=component.getAccessor();
                    if(accessor==null||ids.containsKey(accessor)||!good(accessor.asType(),0))continue;
                    String q=qualified(accessor),sig=signature(accessor),canonical="method:"+q+":"+sig;
                    if(q.isEmpty())continue;
                    String key=d.key+":implicit-record-accessor:"+q+":"+sig;
                    declarations.add(new Decl(accessor,record,key,"method",accessor.getSimpleName().toString(),q,sig,str(accessor.asType()),d.file,d.line,d.col,d.end,canonical,"RECORD_ACCESSOR"));
                    declarationKeys.merge(canonical,1,Integer::sum);ids.put(accessor,key);
                }
            }
            // Duplicate semantic declarations cannot be treated as unique call targets.
            for(var d:declarations) if(declarationKeys.getOrDefault(d.canonical,0)>1) ids.remove(d.el);
            for(var d:declarations){
                String quality=declarationKeys.getOrDefault(d.canonical,0)==1?"QUALIFIED":"SNAPSHOT_LOCAL";
                if(!d.origin.equals("UNKNOWN"))row("GENSYM",d.file,d.key,ids.getOrDefault(d.owner,""),d.kind,d.name,d.q,d.sig,d.typ,d.line,d.col,d.end,quality,d.origin);
                else row("SYM",d.file,d.key,ids.getOrDefault(d.owner,""),d.kind,d.name,d.q,d.sig,d.typ,d.line,d.col,d.end,quality);
            }
            if(schema && !globalError){
                for(var d:declarations){
                    if(!ids.containsKey(d.el)||!d.origin.equals("HANDWRITTEN"))continue;
                    if(d.el instanceof TypeElement t && t.getKind()==ElementKind.CLASS){
                        row("JPA_TYPE",d.file,d.key,str(t.getSuperclass()),str(t.getModifiers().contains(Modifier.ABSTRACT)),str(errors.getOrDefault(d.file,List.of()).isEmpty()));
                    }
                    if(d.el instanceof VariableElement v && v.getKind()==ElementKind.FIELD && ids.containsKey(d.owner)){
                        String target=v.asType() instanceof DeclaredType dt?ids.getOrDefault(dt.asElement(),""):"";
                        row("JPA_FIELD",d.file,d.key,str(v.getModifiers().contains(Modifier.STATIC)),str(v.getModifiers().contains(Modifier.TRANSIENT)),target,str(good(v.asType(),0)));
                    }
                    if(repositories && d.el instanceof ExecutableElement m && d.kind.equals("method") && d.owner instanceof TypeElement own && own.getKind()==ElementKind.INTERFACE){
                        row("JPA_QUERY_METHOD",d.file,d.key,str(m.getModifiers().contains(Modifier.ABSTRACT)),str(errors.getOrDefault(d.file,List.of()).isEmpty()),str(m.getAnnotationMirrors().size()));
                        for(var a:m.getAnnotationMirrors()){
                            if(!(a.getAnnotationType().asElement() instanceof TypeElement at))continue;
                            String q=qualified(at);
                            if(!q.equals("org.springframework.data.jpa.repository.Query") && !q.equals("org.springframework.data.jpa.repository.Modifying"))continue;
                            String state=trees.getPath(at)==null && good(at.asType(),0) && errors.getOrDefault(d.file,List.of()).isEmpty()?"BOUND":"INVALID";
                            String packed=schemaAnnotation(a,trees,els,0);
                            if(packed==null || packed.length()>3500){packed="{}";state="INVALID";}
                            row("JPA_QUERY_ANNOTATION",d.file,d.key,q,els.getBinaryName(at).toString(),state,packed);
                        }
                    }
                    for(var a:d.el.getAnnotationMirrors()){
                        if(!(a.getAnnotationType().asElement() instanceof TypeElement at))continue;
                        String q=qualified(at);
                        boolean tx=q.equals("org.springframework.transaction.annotation.Transactional");
                        if(!tx&&!q.startsWith("jakarta.persistence.")&&!q.startsWith("javax.persistence."))continue;
                        String state=trees.getPath(at)==null && good(at.asType(),0) && errors.getOrDefault(d.file,List.of()).isEmpty()?"BOUND":"INVALID";
                        String packed=schemaAnnotation(a,trees,els,0);
                        if(packed==null || packed.length()>3500){packed="{}";state="INVALID";}
                        row(tx?"TX_ANNOTATION":"JPA_ANNOTATION",d.file,d.key,q,els.getBinaryName(at).toString(),state,packed);
                    }
                }
            }
            if(repositories && !globalError){
                for(var d:declarations){
                    if(!ids.containsKey(d.el)||!errors.getOrDefault(d.file,List.of()).isEmpty()||!good(d.el.asType(),0))continue;
                    if(d.el instanceof TypeElement t && t.getKind()==ElementKind.INTERFACE && d.origin.equals("HANDWRITTEN")){
                        for(var parent:t.getInterfaces())if(parent instanceof DeclaredType dt && dt.asElement() instanceof TypeElement base && REPOSITORY_BASES.contains(qualified(base)) && trees.getPath(base)==null && dt.getTypeArguments().size()==2){
                            var domain=dt.getTypeArguments().get(0);var pk=dt.getTypeArguments().get(1);
                            if(domain instanceof DeclaredType dd && dd.getTypeArguments().isEmpty() && pk.getKind()==TypeKind.DECLARED && good(pk,0) && ids.containsKey(dd.asElement()))
                                row("REPO_BIND",d.file,d.key,ids.get(dd.asElement()),qualified(base),els.getBinaryName(base).toString(),str(pk));
                        }
                    }
                    if(d.el instanceof ExecutableElement ctor && d.kind.equals("constructor") && d.owner instanceof TypeElement owner && ids.containsKey(owner)){
                        var ctors=owner.getEnclosedElements().stream().filter(e->e.getKind()==ElementKind.CONSTRUCTOR).toList();
                        String annotation=annotationBinary(ctor,"org.springframework.beans.factory.annotation.Autowired",trees,els);
                        String mode=!annotation.isEmpty()?"AUTOWIRED_CONSTRUCTOR":ctors.size()==1?"SINGLE_CONSTRUCTOR":"";
                        if(!mode.isEmpty())for(var param:ctor.getParameters()) injection(d,param.asType(),param.getSimpleName().toString(),mode,annotation,declarations,ids,types,trees,els);
                    }
                    if(d.el instanceof VariableElement field && d.kind.equals("field") && !field.getModifiers().contains(Modifier.STATIC) && !field.getModifiers().contains(Modifier.FINAL)){
                        String annotation=annotationBinary(field,"org.springframework.beans.factory.annotation.Autowired",trees,els);
                        if(!annotation.isEmpty())injection(d,field.asType(),field.getSimpleName().toString(),"AUTOWIRED_FIELD",annotation,declarations,ids,types,trees,els);
                    }
                    if(d.el instanceof ExecutableElement m && d.kind.equals("method") && d.origin.equals("HANDWRITTEN")){
                        String a=annotationBinary(m,"org.springframework.context.annotation.Bean",trees,els);
                        if(!a.isEmpty() && m.getReturnType() instanceof DeclaredType rt && good(rt,0))row("BEAN_DECL",d.file,d.key,a,str(rt),ids.getOrDefault(rt.asElement(),""));
                    }
                }
            }
            for(var unit:units){
                String file=rel(root,unit.getSourceFile()); if(parseBad.contains(file))continue;
                new Scan(unit,root,trees,els,types,ids,errors,globalError){
                    @Override public Void visitAnnotation(AnnotationTree a,Void p){
                        if(framework && original.contains(a) && real(a)){
                            TreePath parent=getCurrentPath().getParentPath();
                            if(parent!=null && parent.getLeaf() instanceof ModifiersTree) parent=parent.getParentPath();
                            if(parent!=null && (parent.getLeaf() instanceof ClassTree || parent.getLeaf() instanceof MethodTree) && original.contains(parent.getLeaf())){
                                Element owner=trees.getElement(parent);
                                Element annotation=trees.getElement(new TreePath(getCurrentPath(),a.getAnnotationType()));
                                if(owner!=null && annotation instanceof TypeElement at && ids.containsKey(owner) && SPRING_ANNOTATIONS.contains(qualified(at))){
                                    String q=qualified(at); Tree token=a.getAnnotationType();
                                    String state=globalError||hasError(a)||!good(at.asType(),0)||trees.getPath(at)!=null?"INVALID":"BOUND";
                                    // Conservative boundary: direct controllers with custom superclasses/interfaces
                                    // may inherit mapping metadata; do not claim their effective paths yet.
                                    if(owner instanceof TypeElement ot && (q.endsWith(".RestController")||q.equals("org.springframework.stereotype.Controller")) && (!ot.getInterfaces().isEmpty() || !str(ot.getSuperclass()).equals("java.lang.Object")))state="INVALID";
                                    List<AnnotationMirror> matches=new ArrayList<>();
                                    for(var m:owner.getAnnotationMirrors())if(m.getAnnotationType().asElement().equals(at))matches.add(m);
                                    Map<String,String> values=new TreeMap<>();
                                    if(matches.size()!=1)state="INVALID";
                                    else for(var entry:matches.get(0).getElementValues().entrySet()){
                                        String key=entry.getKey().getSimpleName().toString();
                                        String packed=packAnnotation(entry.getValue());
                                        if(packed==null||packed.length()>3000){state="INVALID";break;}
                                        values.put(key,packed);
                                    }
                                    // Publish only directly written, compiler-attributed annotations. No arbitrary source snippets.
                                    String attributes=String.join(";",values.entrySet().stream().map(e->e.getKey()+"="+e.getValue()).toList());
                                    if(attributes.length()>3500){state="INVALID";attributes="";}
                                    row("SPRING_ANNOTATION",file,ids.get(owner),q,els.getBinaryName(at).toString(),state,line(a),col(a),endLine(a),str(start(token)),str(end(token)),attributes);
                                }else if(owner!=null && ids.containsKey(owner) && (annotation==null || !good(annotation.asType(),0))){
                                    // Unbound mapping-like spelling is only a blocker, never evidence of a Spring mapping.
                                    Tree token=a.getAnnotationType();String raw=token.toString();
                                    for(String q:SPRING_ANNOTATIONS)if(raw.equals(q)||raw.equals(q.substring(q.lastIndexOf('.')+1)))
                                        row("SPRING_ANNOTATION",file,ids.get(owner),q,"","INVALID",line(a),col(a),endLine(a),str(start(token)),str(end(token)),"");
                                }
                            }
                        }
                        return super.visitAnnotation(a,p);
                    }
                    @Override void reference(Tree t,Tree target,String kind,String spelling,List<? extends ExpressionTree> args){
                        if(!real(t))return;
                        if(generated){
                            // Do not publish invented call sites inside generated bodies or rewritten trees.
                            long[] before=positions.get(t);
                            if(before==null||before[0]!=start(t)||before[1]!=end(t))return;
                            for(TreePath p=getCurrentPath();p!=null;p=p.getParentPath())if((p.getLeaf() instanceof MethodTree||p.getLeaf() instanceof ClassTree)&&!original.contains(p.getLeaf()))return;
                        }
                        TreePath tp=target==t?getCurrentPath():new TreePath(getCurrentPath(),target);
                        Element el=trees.getElement(tp); String targetId="",status="UNRESOLVED",ownership="UNKNOWN",q="",binary="";
                        String reason=globalError?"module_compiler_error":hasError(t)?"diagnostic_overlaps_reference":el==null?"no_element_binding":!good(el.asType(),0)?"invalid_declared_type":!good(trees.getTypeMirror(tp),0)?"invalid_reference_type":"";
                        if(reason.isEmpty())for(var a:args)if(!good(trees.getTypeMirror(new TreePath(getCurrentPath(),a)),0)){reason="unresolved_argument_type";break;}
                        if(reason.isEmpty()&&target instanceof MemberSelectTree m && !good(trees.getTypeMirror(new TreePath(tp,m.getExpression())),0))reason="unresolved_receiver_type";
                        boolean valid=reason.isEmpty();
                        if(valid){
                            targetId=ids.getOrDefault(el,"");
                            if(!targetId.isEmpty()){status="STATIC_RESOLVED";ownership="PROJECT";q=qualified(el);}
                            else if(trees.getPath(el)==null){
                                ModuleElement mod=els.getModuleOf(el);
                                if(mod!=null && (mod.getQualifiedName().toString().startsWith("java.")||mod.getQualifiedName().toString().startsWith("jdk."))){status="EXTERNAL";ownership="STANDARD_LIBRARY";q=qualified(el);}
                                else {Element owner=el; while(owner!=null && !(owner instanceof TypeElement))owner=owner.getEnclosingElement(); if(owner instanceof TypeElement ot){binary=els.getBinaryName(ot).toString(); if(!binary.isEmpty()){status="EXTERNAL";ownership="EXTERNAL";q=qualified(el);}}}
                            }
                        }
                        if(status.equals("UNRESOLVED")&&reason.isEmpty())reason="target_not_indexed";
                        row("REF",file,kind,spelling,line(t),col(t),endLine(t),caller(),targetId,status,ownership,q,!status.equals("UNRESOLVED")&&el!=null?signature(el):"",binary,reason,str(start(t)),str(end(t)));
                        if(schema && kind.equals("FIELD_ACCESS") && status.equals("STATIC_RESOLVED") && el.getKind()==ElementKind.FIELD){
                            TreePath parent=getCurrentPath().getParentPath();
                            Tree pt=parent==null?null:parent.getLeaf();
                            boolean write=(pt instanceof AssignmentTree a && a.getVariable()==t)||(pt instanceof CompoundAssignmentTree ca && ca.getVariable()==t);
                            if(pt instanceof UnaryTree u && u.getExpression()==t && Set.of(Tree.Kind.PREFIX_INCREMENT,Tree.Kind.PREFIX_DECREMENT,Tree.Kind.POSTFIX_INCREMENT,Tree.Kind.POSTFIX_DECREMENT).contains(pt.getKind()))write=true;
                            if(write&&!caller().isEmpty())row("TX_FIELD_WRITE",file,caller(),targetId,str(start(t)),str(end(t)));
                        }
                        if(repositories && kind.equals("CALL") && !status.equals("UNRESOLVED") && target instanceof MemberSelectTree m){
                            var rt=trees.getTypeMirror(new TreePath(tp,m.getExpression()));
                            if(rt instanceof DeclaredType dt && dt.asElement() instanceof TypeElement re && ids.containsKey(re) && re.getKind()==ElementKind.INTERFACE)
                                row("REPO_RECEIVER",file,str(start(t)),str(end(t)),spelling,ids.get(re));
                        }
                    }
                }.scan(unit,null);
            }
        }
    }
    static String schemaQuote(String s){
        StringBuilder b=new StringBuilder("\"");
        for(char c:s.toCharArray()){if(c=='\"'||c=='\\')b.append('\\').append(c);else if(c<32)b.append(String.format("\\u%04x",(int)c));else b.append(c);}
        return b.append('\"').toString();
    }
    static String schemaAnnotation(AnnotationMirror a,Trees trees,Elements els,int depth){
        if(depth>5||!(a.getAnnotationType().asElement() instanceof TypeElement t)||trees.getPath(t)!=null||!good(t.asType(),0))return null;
        List<String> kv=new ArrayList<>();
        for(var entry:a.getElementValues().entrySet()){
            String v;
            if(Set.of("jakarta.persistence.EntityListeners","javax.persistence.EntityListeners").contains(qualified(t)) && entry.getKey().getSimpleName().contentEquals("value")){
                // Record bound class literals as metadata only. Never instantiate listeners.
                Object raw=entry.getValue().getValue();if(!(raw instanceof List<?> list))return null;
                List<String> names=new ArrayList<>();for(Object o:list){
                    if(!(o instanceof AnnotationValue av)||!(av.getValue() instanceof DeclaredType dt)||!good(dt,0)||!(dt.asElement() instanceof TypeElement listener))return null;
                    names.add(schemaQuote(qualified(listener)));
                }
                v="["+String.join(",",names)+"]";
            }else v=schemaValue(entry.getValue(),trees,els,depth+1);
            if(v==null)return null;
            kv.add(schemaQuote(entry.getKey().getSimpleName().toString())+":"+v);
        }
        Collections.sort(kv);
        return "{\"annotation\":"+schemaQuote(qualified(t))+",\"binary\":"+schemaQuote(els.getBinaryName(t).toString())+",\"values\":{"+String.join(",",kv)+"}}";
    }
    static String schemaValue(AnnotationValue a,Trees trees,Elements els,int depth){
        if(depth>5)return null;Object v=a.getValue();
        if(v instanceof String s)return schemaQuote(s);
        if(v instanceof Boolean||v instanceof Integer||v instanceof Long||v instanceof Short||v instanceof Byte)return str(v);
        if(v instanceof VariableElement e && e.getEnclosingElement() instanceof TypeElement t && trees.getPath(t)==null)return schemaQuote(qualified(t)+"."+e.getSimpleName());
        if(v instanceof AnnotationMirror m)return schemaAnnotation(m,trees,els,depth+1);
        if(v instanceof List<?> list){List<String> items=new ArrayList<>();for(Object o:list){if(!(o instanceof AnnotationValue av))return null;String x=schemaValue(av,trees,els,depth+1);if(x==null)return null;items.add(x);}return "["+String.join(",",items)+"]";}
        return null;
    }
    static final Set<String> REPOSITORY_BASES=Set.of("org.springframework.data.jpa.repository.JpaRepository","org.springframework.data.repository.CrudRepository","org.springframework.data.repository.ListCrudRepository","org.springframework.data.repository.Repository","org.springframework.data.repository.PagingAndSortingRepository","org.springframework.data.repository.ListPagingAndSortingRepository");
    static String annotationBinary(Element e,String name,Trees trees,Elements els){
        for(var a:e.getAnnotationMirrors())if(a.getAnnotationType().asElement() instanceof TypeElement t && qualified(t).equals(name)&&trees.getPath(t)==null&&good(t.asType(),0))return els.getBinaryName(t).toString();return "";
    }
    static void injection(Decl d,TypeMirror type,String name,String mode,String annotation,List<Decl> declarations,Map<Element,String> ids,Types types,Trees trees,Elements els){
        if(!(type instanceof DeclaredType dt)||!good(type,0)||!dt.getTypeArguments().isEmpty()||!(dt.asElement() instanceof TypeElement target))return;
        String targetKey=ids.getOrDefault(target,"");
        String binary=trees.getPath(target)==null?els.getBinaryName(target).toString():"";
        if(targetKey.isEmpty()&&binary.isEmpty())return;
        row("INJECTION_DECL",d.file,d.key,mode,name,qualified(target),targetKey,binary,annotation);
        // Exact type and compiler-proven subtypes are candidates only. Python filters bean evidence.
        if(targetKey.isEmpty())return;
        for(var c:declarations)if(c.el instanceof TypeElement t&&ids.containsKey(t)&&good(t.asType(),0)&&t.getTypeParameters().isEmpty()&&(t.getKind()==ElementKind.INTERFACE || (t.getKind()==ElementKind.CLASS&&!t.getModifiers().contains(Modifier.ABSTRACT)))&&types.isAssignable(t.asType(),type))
            row("INJECTION_CANDIDATE",d.file,d.key,name,c.key);
    }
    static final Set<String> SPRING_ANNOTATIONS=Set.of(
        "org.springframework.web.bind.annotation.RestController", "org.springframework.stereotype.Controller",
        "org.springframework.web.bind.annotation.RequestMapping", "org.springframework.web.bind.annotation.GetMapping",
        "org.springframework.web.bind.annotation.PostMapping", "org.springframework.web.bind.annotation.PutMapping",
        "org.springframework.web.bind.annotation.DeleteMapping", "org.springframework.web.bind.annotation.PatchMapping");
    static String packAnnotation(AnnotationValue value){
        Object v=value.getValue();
        if(v instanceof String s)return "s"+Base64.getEncoder().encodeToString(s.getBytes(StandardCharsets.UTF_8));
        if(v instanceof VariableElement e && e.getEnclosingElement() instanceof TypeElement t && t.getQualifiedName().contentEquals("org.springframework.web.bind.annotation.RequestMethod"))return "e"+e.getSimpleName();
        if(v instanceof List<?> list){
            List<String> items=new ArrayList<>();
            for(Object item:list){if(!(item instanceof AnnotationValue av))return null;String packed=packAnnotation(av);if(packed==null||packed.startsWith("a"))return null;items.add(packed);}
            return "a"+String.join(",",items);
        }
        return null;
    }
    record Decl(Element el,Element owner,String key,String kind,String name,String q,String sig,String typ,String file,String line,String col,String end,String canonical,String origin){}
    static String rel(Path root,JavaFileObject src){return root.relativize(Path.of(src.toUri())).toString().replace(File.separatorChar,'/');}
    static String qualified(Element e){
        if(e instanceof TypeElement t)return str(t.getQualifiedName());
        if(e.getEnclosingElement() instanceof TypeElement t && !t.getQualifiedName().toString().isEmpty())return t.getQualifiedName()+"."+e.getSimpleName();
        return "";
    }
    static String signature(Element e){return e instanceof ExecutableElement m?"("+String.join(",",m.getParameters().stream().map(p->str(p.asType())).toList())+")":"";}
    static class Scan extends TreePathScanner<Void,Void>{
        final CompilationUnitTree unit; final String file,source; final Trees trees; final Elements els; final Types types; final Map<Element,String> ids; final Map<String,List<Long>> errors; final boolean globalError;
        Scan(CompilationUnitTree u,Path root,Trees t,Elements e,Types ty,Map<Element,String> ids,Map<String,List<Long>> errs,boolean global) throws IOException{unit=u;file=rel(root,u.getSourceFile());source=u.getSourceFile().getCharContent(true).toString();trees=t;els=e;types=ty;this.ids=ids;errors=errs;globalError=global;}
        long start(Tree t){return trees.getSourcePositions().getStartPosition(unit,t);}
        long end(Tree t){return trees.getSourcePositions().getEndPosition(unit,t);}
        boolean real(Tree t){return start(t)>=0&&end(t)>start(t)&&end(t)<=source.length();}
        String line(Tree t){return str(unit.getLineMap().getLineNumber(start(t)));}
        String endLine(Tree t){return str(unit.getLineMap().getLineNumber(end(t)-1));}
        String col(Tree t){int p=(int)start(t);int ls=source.lastIndexOf('\n',p-1)+1;return str(source.substring(ls,p).getBytes(StandardCharsets.UTF_8).length+1);}
        boolean hasError(Tree t){return errors.getOrDefault(file,List.of()).stream().anyMatch(p->p>=start(t)&&p<end(t));}
        String caller(){for(TreePath p=getCurrentPath().getParentPath();p!=null;p=p.getParentPath()){
            if(p.getLeaf() instanceof MethodTree||p.getLeaf() instanceof ClassTree||p.getLeaf() instanceof VariableTree){String id=ids.get(trees.getElement(p));if(id!=null)return id;}
        }return "";}
        void declare(Tree t,String kind,String name){}
        void reference(Tree t,Tree target,String kind,String spelling,List<? extends ExpressionTree> args){}
        @Override public Void visitClass(ClassTree t,Void p){declare(t,t.getKind().name().toLowerCase(Locale.ROOT),t.getSimpleName().toString());return super.visitClass(t,p);}
        @Override public Void visitMethod(MethodTree t,Void p){declare(t,t.getReturnType()==null?"constructor":"method",t.getName().toString());return super.visitMethod(t,p);}
        @Override public Void visitVariable(VariableTree t,Void p){Element el=trees.getElement(getCurrentPath());if(el!=null && (el.getKind()==ElementKind.FIELD||el.getKind()==ElementKind.ENUM_CONSTANT||el.getKind()==ElementKind.RECORD_COMPONENT))declare(t,el.getKind().name().toLowerCase(Locale.ROOT),t.getName().toString());return super.visitVariable(t,p);}
        String spelling(Tree t){if(t instanceof IdentifierTree i)return i.getName().toString();if(t instanceof MemberSelectTree m)return m.getIdentifier().toString();return "[dynamic]";}
        @Override public Void visitMethodInvocation(MethodInvocationTree t,Void p){reference(t,t.getMethodSelect(),"CALL",spelling(t.getMethodSelect()),t.getArguments());return super.visitMethodInvocation(t,p);}
        @Override public Void visitNewClass(NewClassTree t,Void p){reference(t,t,"CONSTRUCT",spelling(t.getIdentifier()),t.getArguments());return super.visitNewClass(t,p);}
        @Override public Void visitMemberReference(MemberReferenceTree t,Void p){reference(t,t,"METHOD_REFERENCE",t.getName().toString(),List.of());return super.visitMemberReference(t,p);}
        @Override public Void visitImport(ImportTree t,Void p){reference(t,t.getQualifiedIdentifier(),"IMPORT",str(t.getQualifiedIdentifier()),List.of());return null;}
        @Override public Void visitIdentifier(IdentifierTree t,Void p){typeOrField(t);return super.visitIdentifier(t,p);}
        @Override public Void visitMemberSelect(MemberSelectTree t,Void p){typeOrField(t);return super.visitMemberSelect(t,p);}
        void typeOrField(Tree t){Element el=trees.getElement(getCurrentPath());if(el instanceof TypeElement)reference(t,t,"TYPE_USE",spelling(t),List.of());else if(el!=null && (el.getKind()==ElementKind.FIELD||el.getKind()==ElementKind.ENUM_CONSTANT))reference(t,t,"FIELD_ACCESS",spelling(t),List.of());}
    }
}
