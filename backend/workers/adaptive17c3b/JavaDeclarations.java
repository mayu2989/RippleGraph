import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import javax.tools.*;
import javax.lang.model.element.*;
import javax.lang.model.type.*;
import javax.lang.model.util.*;
import com.sun.source.tree.*;
import com.sun.source.util.*;

// Trusted tool only: parse/analyze, never generate, run or process uploaded code.
class JavaDeclarations {
 static void row(Object... fields) {
   System.out.println(String.join("\t",Arrays.stream(fields).map(x->Base64.getEncoder().encodeToString(String.valueOf(x).getBytes(StandardCharsets.UTF_8))).toList()));
 }
 static boolean known(TypeMirror t){return t!=null && !Set.of(TypeKind.ERROR,TypeKind.NONE,TypeKind.OTHER,TypeKind.VOID).contains(t.getKind());}
 public static void main(String[] args) throws Exception {
   Path root=Path.of(args[0]).toRealPath(), empty=Path.of(args[1]);
   List<Path> files;try(var s=Files.walk(root)){files=s.filter(p->p.toString().endsWith(".java")&&Files.isRegularFile(p)).sorted().toList();}
   var compiler=ToolProvider.getSystemJavaCompiler();var diagnostics=new DiagnosticCollector<JavaFileObject>();
   try(var fm=compiler.getStandardFileManager(diagnostics,Locale.ROOT,StandardCharsets.UTF_8)){
     fm.setLocationFromPaths(StandardLocation.CLASS_PATH,List.of(empty));fm.setLocationFromPaths(StandardLocation.SOURCE_PATH,List.of(empty));
     var task=(JavacTask)compiler.getTask(null,fm,diagnostics,List.of("-proc:none","-implicit:none","-encoding","UTF-8"),null,fm.getJavaFileObjectsFromPaths(files));
     List<CompilationUnitTree> units=new ArrayList<>();task.parse().forEach(units::add);
     Set<JavaFileObject> bad=new HashSet<>();for(var d:diagnostics.getDiagnostics())if(d.getKind()==Diagnostic.Kind.ERROR){if(d.getSource()==null)throw new IllegalStateException("global parse error");bad.add(d.getSource());}
     task.analyze();Trees trees=Trees.instance(task);Elements els=task.getElements();Types types=task.getTypes();
     for(var d:diagnostics.getDiagnostics())if(d.getKind()==Diagnostic.Kind.ERROR&&d.getSource()==null)throw new IllegalStateException("global compiler error");
     var positions=trees.getSourcePositions();int[] count={0};
     for(var unit:units){String file=root.relativize(Path.of(unit.getSourceFile().toUri())).toString();
       if(bad.contains(unit.getSourceFile())){row("FILE",file,"PARSE_ERROR");continue;}
       row("FILE",file,"ANALYZED");
       new TreePathScanner<Void,Void>(){
         @Override public Void visitMethodInvocation(MethodInvocationTree call,Void v){
           if(++count[0]>20000)throw new IllegalStateException("site budget");
           var path=getCurrentPath();long a=positions.getStartPosition(unit,call),b=positions.getEndPosition(unit,call);
           if(a<0||b<=a)return super.visitMethodInvocation(call,v);
           if(!(call.getMethodSelect() instanceof MemberSelectTree select))return super.visitMethodInvocation(call,v);
           // A fallback is justified only when argument attribution is incomplete.
           if(call.getArguments().stream().allMatch(x->known(trees.getTypeMirror(new TreePath(path,x)))))return super.visitMethodInvocation(call,v);
           var sp=new TreePath(path,select);var rp=new TreePath(sp,select.getExpression());var rt=trees.getTypeMirror(rp);
           if(!(rt instanceof DeclaredType dt)||rt.getKind()==TypeKind.ERROR||!(dt.asElement() instanceof TypeElement receiver)||trees.getPath(receiver)==null)return super.visitMethodInvocation(call,v);
           // Do not select by arity among overloads, or infer through an incomplete hierarchy.
           if(!hierarchy(receiver,new HashSet<>(),0))return super.visitMethodInvocation(call,v);
           var named=els.getAllMembers(receiver).stream().filter(x->x.getKind()==ElementKind.METHOD&&x.getSimpleName().contentEquals(select.getIdentifier())).toList();
           if(named.size()!=1||!(named.get(0) instanceof ExecutableElement target)||target.isVarArgs()||target.getParameters().size()!=call.getArguments().size())return super.visitMethodInvocation(call,v);
           boolean staticReceiver=trees.getElement(rp) instanceof TypeElement;
           if(staticReceiver!=target.getModifiers().contains(Modifier.STATIC))return super.visitMethodInvocation(call,v);
           try{if(!trees.isAccessible(trees.getScope(path),target,dt))return super.visitMethodInvocation(call,v);}catch(RuntimeException ex){return super.visitMethodInvocation(call,v);}
           for(int i=0;i<target.getParameters().size();i++){
             var arg=trees.getTypeMirror(new TreePath(path,call.getArguments().get(i)));var param=target.getParameters().get(i).asType();
             if(!known(param)||param.getKind()==TypeKind.TYPEVAR|| (known(arg)&&!types.isAssignable(arg,param)))return super.visitMethodInvocation(call,v);
           }
           var tp=trees.getPath(target);if(tp==null||!(tp.getLeaf() instanceof MethodTree)||bad.contains(tp.getCompilationUnit().getSourceFile()))return super.visitMethodInvocation(call,v);
           // Require an executable method owner. Do not attribute lambdas or nested classes to outer methods.
           TreePath owner=path.getParentPath();while(owner!=null&&!(owner.getLeaf() instanceof MethodTree)){
             if(owner.getLeaf() instanceof LambdaExpressionTree||owner.getLeaf() instanceof ClassTree)return super.visitMethodInvocation(call,v);owner=owner.getParentPath();}
           if(owner==null)return super.visitMethodInvocation(call,v);
           var targetUnit=tp.getCompilationUnit();String dest=root.relativize(Path.of(targetUnit.getSourceFile().toUri())).toString();
           long oa=positions.getStartPosition(unit,owner.getLeaf()),ob=positions.getEndPosition(unit,owner.getLeaf()),ta=positions.getStartPosition(targetUnit,tp.getLeaf()),tb=positions.getEndPosition(targetUnit,tp.getLeaf());
           if(oa>=0&&ob>oa&&ta>=0&&tb>ta)row("CANDIDATE",file,a,b,oa,ob,((MethodTree)owner.getLeaf()).getName(),dest,ta,tb,target.getSimpleName());
           return super.visitMethodInvocation(call,v);
         }
         boolean hierarchy(TypeElement e,Set<Element> seen,int depth){if(depth>32)return false;if(!seen.add(e))return true;for(var t:types.directSupertypes(e.asType())){if(!(t instanceof DeclaredType d)||t.getKind()==TypeKind.ERROR||!(d.asElement() instanceof TypeElement p)||!hierarchy(p,seen,depth+1))return false;}return true;}
       }.scan(unit,null);
     }
     row("SUMMARY",count[0],Runtime.version().toString());
   }
 }
}
