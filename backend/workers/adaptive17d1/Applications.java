import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import javax.tools.*;
import com.sun.source.tree.*;
import com.sun.source.util.*;

/** Trusted syntax-only parser. Never attributes or executes uploaded code. */
class Applications {
    static void row(String... fields) {
        System.out.println(String.join("\t", Arrays.stream(fields).map(s -> Base64.getEncoder().encodeToString(s.getBytes(StandardCharsets.UTF_8))).toList()));
    }
    static String b64(String s) {return Base64.getEncoder().encodeToString(s.getBytes(StandardCharsets.UTF_8));}
    static String literal(ExpressionTree e,int depth) {
        if(depth>12)return null;
        if(e instanceof LiteralTree l && l.getValue() instanceof String s)return s;
        if(e instanceof ParenthesizedTree p)return literal(p.getExpression(),depth+1);
        if(e instanceof BinaryTree b && b.getKind()==Tree.Kind.PLUS){String a=literal(b.getLeftOperand(),depth+1),c=literal(b.getRightOperand(),depth+1); if(a!=null&&c!=null&&a.length()+c.length()<=2048)return a+c;}
        return null;
    }
    static String value(ExpressionTree e) {
        String s=literal(e,0); if(s!=null&&s.length()<=2048)return "L:"+b64(s);
        if(e instanceof NewArrayTree a && a.getInitializers()!=null && a.getInitializers().size()<=128){List<String> vals=new ArrayList<>(); for(var x:a.getInitializers()){String v=value(x);if(!v.startsWith("L:")&&!v.startsWith("R:"))return "U";vals.add(v);}return "A:"+String.join(",",vals);}
        if(e instanceof IdentifierTree || e instanceof MemberSelectTree)return "R:"+b64(e.toString());
        return "U";
    }
    public static void main(String[] args) throws Exception {
        Path root=Path.of(args[0]).toRealPath();
        var compiler=ToolProvider.getSystemJavaCompiler();var diagnostics=new DiagnosticCollector<JavaFileObject>();
        try(var fm=compiler.getStandardFileManager(diagnostics,Locale.ROOT,StandardCharsets.UTF_8)) {
            List<Path> files;try(var stream=Files.walk(root)){files=stream.filter(p->Files.isRegularFile(p)&&p.toString().endsWith(".java")).sorted().toList();}
            if(files.isEmpty())return;
            fm.setLocationFromPaths(StandardLocation.CLASS_PATH,List.of(Path.of(args[1])));
            JavacTask task=(JavacTask)compiler.getTask(null,fm,diagnostics,List.of("-proc:none"),null,fm.getJavaFileObjectsFromPaths(files));
            var pos=Trees.instance(task).getSourcePositions();
            for(var unit:task.parse()){
                String file=root.relativize(Path.of(unit.getSourceFile().toUri())).toString().replace('\\','/');String pkg=unit.getPackageName()==null?"":unit.getPackageName().toString();
                row("FILE",file,pkg);
                for(var i:unit.getImports())row("IMPORT",file,i.getQualifiedIdentifier().toString(),i.isStatic()?"STATIC":"TYPE",Long.toString(pos.getStartPosition(unit,i)),Long.toString(pos.getEndPosition(unit,i)));
                new TreePathScanner<Void,Void>(){
                    String start(Tree t){return Long.toString(pos.getStartPosition(unit,t));}
                    String end(Tree t){return Long.toString(pos.getEndPosition(unit,t));}
                    public Void visitClass(ClassTree c,Void p){row("TYPE",file,c.getSimpleName().toString());return super.visitClass(c,p);}
                    public Void visitTypeParameter(TypeParameterTree t,Void p){row("TYPE",file,t.getName().toString());return super.visitTypeParameter(t,p);}
                    public Void visitAnnotation(AnnotationTree a,Void p){
                        TreePath parent=getCurrentPath().getParentPath();if(parent!=null&&parent.getLeaf() instanceof ModifiersTree)parent=parent.getParentPath();
                        Tree owner=parent==null?null:parent.getLeaf();
                        if(owner!=null&&pos.getStartPosition(unit,a)>=0&&pos.getEndPosition(unit,a)>pos.getStartPosition(unit,a)){
                            String name=owner instanceof MethodTree m?m.getName().toString():owner instanceof ClassTree c?c.getSimpleName().toString():owner instanceof VariableTree v?v.getName().toString():"";
                            String parentClass="-1", shape="UNKNOWN";
                            if(owner instanceof ClassTree c)shape=(parent.getParentPath()!=null&&parent.getParentPath().getLeaf() instanceof CompilationUnitTree&&c.getKind()==Tree.Kind.CLASS&&c.getExtendsClause()==null&&c.getImplementsClause().isEmpty()&&!c.getModifiers().getFlags().contains(javax.lang.model.element.Modifier.ABSTRACT))?"PLAIN_CLASS":"OTHER_CLASS";
                            if(owner instanceof MethodTree m&&parent.getParentPath()!=null&&parent.getParentPath().getLeaf() instanceof ClassTree c){parentClass=start(c);shape=m.getBody()!=null&&!m.getModifiers().getFlags().contains(javax.lang.model.element.Modifier.STATIC)?"INSTANCE_METHOD":"OTHER_METHOD";}
                            row("APPLICATION",file,start(a),end(a),a.getAnnotationType().toString(),owner.getKind().name(),name,start(owner),end(owner),parentClass,shape);
                            for(var arg:a.getArguments()){
                                String key="value";ExpressionTree exp=arg;
                                if(arg instanceof AssignmentTree x){key=x.getVariable().toString();exp=x.getExpression();}
                                row("ARG",file,start(a),key,start(exp),end(exp),value(exp));
                            }
                        }
                        return super.visitAnnotation(a,p);
                    }
                }.scan(unit,null);
            }
            for(var d:diagnostics.getDiagnostics())if(d.getKind()==Diagnostic.Kind.ERROR&&d.getSource()!=null)row("ERROR",root.relativize(Path.of(d.getSource().toUri())).toString().replace('\\','/'),d.getCode(),Long.toString(d.getLineNumber()));
        }
    }
}
