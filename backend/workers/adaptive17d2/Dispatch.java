import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import javax.tools.*;
import javax.lang.model.element.*;
import javax.lang.model.type.*;
import javax.lang.model.util.*;
import com.sun.source.tree.*;
import com.sun.source.util.*;
// Source-only javac attribution. Never generate bytecode or execute project code.
class Dispatch {
 static void row(Object... x){System.out.println(String.join("\t",Arrays.stream(x).map(v->Base64.getEncoder().encodeToString(String.valueOf(v).getBytes(StandardCharsets.UTF_8))).toList()));}
 public static void main(String[] args)throws Exception{
  Path root=Path.of(args[0]).toRealPath(),empty=Path.of(args[1]); List<Path> files;try(var s=Files.walk(root)){files=s.filter(p->p.toString().endsWith(".java")).sorted().toList();}
  var compiler=ToolProvider.getSystemJavaCompiler();var ds=new DiagnosticCollector<JavaFileObject>();
  try(var fm=compiler.getStandardFileManager(ds,Locale.ROOT,StandardCharsets.UTF_8)){
   fm.setLocationFromPaths(StandardLocation.CLASS_PATH,List.of(empty));fm.setLocationFromPaths(StandardLocation.SOURCE_PATH,List.of(empty));
   var task=(JavacTask)compiler.getTask(null,fm,ds,List.of("-proc:none","-implicit:none","-encoding","UTF-8"),null,fm.getJavaFileObjectsFromPaths(files));
   List<CompilationUnitTree> units=new ArrayList<>();task.parse().forEach(units::add);Set<JavaFileObject> bad=new HashSet<>();for(var d:ds.getDiagnostics())if(d.getKind()==Diagnostic.Kind.ERROR){if(d.getSource()==null)throw new IllegalStateException("parse");bad.add(d.getSource());}
   task.analyze();Trees tr=Trees.instance(task);Types types=task.getTypes();Elements els=task.getElements();var pos=tr.getSourcePositions();
   List<ExecutableElement> methods=new ArrayList<>();
   for(var u:units)if(!bad.contains(u.getSourceFile()))new TreePathScanner<Void,Void>(){public Void visitMethod(MethodTree m,Void v){var e=tr.getElement(getCurrentPath());if(e instanceof ExecutableElement x && x.getKind()==ElementKind.METHOD && m.getBody()!=null && !x.getModifiers().contains(Modifier.STATIC)&&!x.getModifiers().contains(Modifier.PRIVATE))methods.add(x);return super.visitMethod(m,v);}}.scan(u,null);
   if(methods.size()>4000)throw new IllegalStateException("method budget");int[] work={0};
   for(var u:units){String f=root.relativize(Path.of(u.getSourceFile().toUri())).toString();row("FILE",f,bad.contains(u.getSourceFile())?"PARSE_ERROR":"ANALYZED");if(bad.contains(u.getSourceFile()))continue;
    new TreePathScanner<Void,Void>(){
     String file(TreePath p){return root.relativize(Path.of(p.getCompilationUnit().getSourceFile().toUri())).toString();}
     long start(TreePath p){return pos.getStartPosition(p.getCompilationUnit(),p.getLeaf());}long end(TreePath p){return pos.getEndPosition(p.getCompilationUnit(),p.getLeaf());}
     boolean valid(TreePath p){return p!=null&&!bad.contains(p.getCompilationUnit().getSourceFile())&&start(p)>=0&&end(p)>start(p);}
     boolean hierarchy(TypeElement e,Set<Element> seen,int depth){if(depth>32)return false;if(!seen.add(e))return true;for(var t:types.directSupertypes(e.asType()))if(!(t instanceof DeclaredType d)||t.getKind()==TypeKind.ERROR||!(d.asElement() instanceof TypeElement p)||!hierarchy(p,seen,depth+1))return false;return true;}
     public Void visitMethodInvocation(MethodInvocationTree c,Void v){var path=getCurrentPath();var el=tr.getElement(path);if(!(el instanceof ExecutableElement target)||target.getKind()!=ElementKind.METHOD)return super.visitMethodInvocation(c,v);var tp=tr.getPath(target);if(!valid(tp)||!valid(path))return super.visitMethodInvocation(c,v);
      var owner=path.getParentPath();while(owner!=null&&!(owner.getLeaf() instanceof MethodTree)){if(owner.getLeaf() instanceof ClassTree||owner.getLeaf() instanceof LambdaExpressionTree)return super.visitMethodInvocation(c,v);owner=owner.getParentPath();}if(!valid(owner))return super.visitMethodInvocation(c,v);
      var mods=target.getModifiers();String mode="VIRTUAL";TypeElement receiver=null;TypeMirror receiverType=null;
      if(mods.contains(Modifier.STATIC)||mods.contains(Modifier.PRIVATE)||mods.contains(Modifier.FINAL))mode="NON_VIRTUAL";
      else if(c.getMethodSelect() instanceof MemberSelectTree s){var rp=new TreePath(new TreePath(path,s),s.getExpression());String text=s.getExpression().toString();if(text.equals("super")||text.endsWith(".super")||s.getExpression() instanceof NewClassTree)mode="EXACT_RECEIVER";else{var t=tr.getTypeMirror(rp);if(t instanceof DeclaredType d&&t.getKind()!=TypeKind.ERROR&&d.asElement() instanceof TypeElement r){receiver=r;receiverType=t;}}}
      else {var ce=tr.getElement(owner);if(ce!=null&&ce.getEnclosingElement() instanceof TypeElement r){receiver=r;receiverType=r.asType();}}
      if(mode.equals("VIRTUAL")&&(receiver==null||!hierarchy(receiver,new HashSet<>(),0)))mode="UNRESOLVED_RECEIVER";
      if(mode.equals("VIRTUAL")&&receiver.getModifiers().contains(Modifier.FINAL))mode="EXACT_RECEIVER";
      List<TreePath> candidates=new ArrayList<>();
      if(mode.equals("VIRTUAL"))for(var m:methods){if(++work[0]>2000000)throw new IllegalStateException("pair budget");if(m.equals(target)||!(m.getEnclosingElement() instanceof TypeElement cls)||cls.getModifiers().contains(Modifier.ABSTRACT)||!hierarchy(cls,new HashSet<>(),0))continue;try{if(types.isSubtype(cls.asType(),receiverType)&&els.overrides(m,target,cls)){var mp=tr.getPath(m);if(valid(mp))candidates.add(mp);}}catch(RuntimeException ex){mode="UNRESOLVED_RECEIVER";candidates.clear();break;}}
      row("CALL",f,start(path),end(path),start(owner),end(owner),((MethodTree)owner.getLeaf()).getName(),file(tp),start(tp),end(tp),target.getSimpleName(),mode,candidates.size());
      for(var mp:candidates)row("IMPL",f,start(path),end(path),file(mp),start(mp),end(mp),((MethodTree)mp.getLeaf()).getName());
      return super.visitMethodInvocation(c,v);
     }
    }.scan(u,null);
   }
   row("SUMMARY",Runtime.version().toString(),ds.getDiagnostics().stream().filter(d->d.getKind()==Diagnostic.Kind.ERROR).count());
  }
 }
}
