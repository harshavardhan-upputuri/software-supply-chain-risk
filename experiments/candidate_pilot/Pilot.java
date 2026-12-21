import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.jar.JarFile;
import org.objectweb.asm.*;
import org.objectweb.asm.tree.*;
import sootup.callgraph.ClassHierarchyAnalysisAlgorithm;
import sootup.core.model.SourceType;
import sootup.java.bytecode.frontend.inputlocation.JavaClassPathAnalysisInputLocation;
import sootup.java.core.views.JavaView;

public class Pilot {
    static boolean scoped;
    static final Map<String,Boolean> platformClasses = new HashMap<>();
    // Class and dispatch risks come from the union of all discovered hierarchies.
    static final Map<String,String> hierarchy = new HashMap<>(), dispatch = new HashMap<>();
    static final Map<String,Set<String>> risks = new HashMap<>();
    static final Set<String> declarations = new HashSet<>();
    static final java.util.regex.Pattern reference = java.util.regex.Pattern.compile("L([^;]+);");
    static final java.security.MessageDigest sha;
    static {
        try { sha = java.security.MessageDigest.getInstance("SHA-256"); }
        catch (java.security.NoSuchAlgorithmException ex) { throw new AssertionError(ex); }
    }
    static void risk(String sig, String type, boolean virtual) {
        if(type==null || hierarchy.isEmpty()) return;
        if(type.startsWith("[")) { descriptor(sig,type); return; }
        String name=type.replace('/','.');
        String witness=hierarchy.get(name);
        String cause="AMBIGUOUS_HIERARCHY";
        if(name.equals(witness)) cause="AMBIGUOUS_CLASS";
        if(witness==null && virtual) {
            witness=dispatch.get(name);
            cause="AMBIGUOUS_DISPATCH";
        }
        if(witness!=null) risks.computeIfAbsent(sig,k->new TreeSet<>())
            .add(cause+"\t"+name+" via "+witness);
    }
    static void descriptor(String sig,String desc) {
        if(hierarchy.isEmpty()) return;
        var refs=reference.matcher(desc);
        while(refs.find()) risk(sig,refs.group(1),false);
    }
    static Set<String> causes(String sig, boolean chaMissing) {
        var reasons=new TreeSet<String>();
        String cls=sig.substring(1,sig.indexOf(':'));
        if(hierarchy.containsKey(cls))
            reasons.add((cls.equals(hierarchy.get(cls))?"AMBIGUOUS_CLASS":"AMBIGUOUS_HIERARCHY")
                        +"\t"+hierarchy.get(cls));
        else if(!owners.containsKey(cls)) {
            boolean platform=platformClasses.computeIfAbsent(cls,
                name->ClassLoader.getPlatformClassLoader().getResource(name.replace('.','/')+".class")!=null);
            reasons.add((platform?"PLATFORM_CLASS":"MISSING_CLASS")+"\t"+cls);
        } else if(!asm.containsKey(sig))
            reasons.add((declarations.contains(sig)?"NO_BODY":"MISSING_DECLARATION")+"\t"+cls);
        else if(chaMissing) reasons.add("CHA_LOOKUP_FAILED\t"+cls);
        if(dynamic.contains(sig)) reasons.add("INVOKEDYNAMIC\tunmodeled bootstrap");
        reasons.addAll(risks.getOrDefault(sig,Set.of()));
        return reasons;
    }
    static int findings(PrintWriter audit, String root, Map<String,String> direct,
                        Map<String,String> parent, Set<String> chaMissing) {
        var reached = new TreeSet<>(direct.keySet());
        reached.addAll(parent.keySet());
        reached.addAll(chaMissing);
        int count=0;
        for(String method:reached) {
            var reasons=causes(method,chaMissing.contains(method));
            if(reasons.isEmpty()) continue;
            count++;
            boolean inAsm=direct.containsKey(method);
            String engine=inAsm?(parent.containsKey(method)?"BOTH":"ASM"):"CHA";
            String caller=inAsm?direct.get(method):parent.get(method);
            for(String reason:reasons) {
                int split=reason.indexOf('\t');
                audit.println(String.join("\t",root,engine,reason.substring(0,split),method,
                                         caller==null?"":caller,reason.substring(split+1)));
            }
        }
        audit.flush();
        if(audit.checkError()) throw new UncheckedIOException(new IOException("Incomplete gap evidence"));
        return count;
    }
    static PrintWriter discovery;
    static PrintWriter inventory;
    static Set<String> dynamic = new HashSet<>();
    static Map<String,List<String>> asm = new HashMap<>();
    static Map<String,Set<String>> owners = new HashMap<>();
    static Set<String> publicMethods = new HashSet<>();
    static Set<String> protectedMethods = new HashSet<>();
    static Set<String> mains = new HashSet<>();
    static Map<String,Map<String,Integer>> staticSites = new HashMap<>();
    static String signature(String owner, String name, String desc) {
        var params = Arrays.stream(Type.getArgumentTypes(desc)).map(Type::getClassName).toList();
        return "<"+owner.replace('/','.')+": "+Type.getReturnType(desc).getClassName()
            +" "+name+"("+String.join(",",params)+")>";
    }
    static void read(byte[] bytes, String gav, String entry) {
        var c = new ClassNode();
        new ClassReader(bytes).accept(c,ClassReader.SKIP_FRAMES);
        if(c.name.equals("module-info")) return;
        if(!entry.equals(c.name+".class")) throw new IllegalArgumentException("Misplaced class: "+entry);
        if(inventory!=null) {
            var row=new ArrayList<>(List.of(c.name.replace('/','.'),gav,HexFormat.of().formatHex(sha.digest(bytes))));
            if(c.superName!=null) row.add(c.superName.replace('/','.'));
            for(String it:c.interfaces) row.add(it.replace('/','.'));
            inventory.println(String.join("\t",row));
        }
        owners.computeIfAbsent(c.name.replace('/','.'), k->new HashSet<>()).add(gav);
        for (var m:c.methods) {
            String sig=signature(c.name,m.name,m.desc);
            if (m.instructions.size()==0) {
                if(discovery==null) declarations.add(sig);
                continue;
            }
            if(discovery!=null) {
                if((m.access & (Opcodes.ACC_SYNTHETIC | Opcodes.ACC_BRIDGE))!=0) continue;
                String kind=null;
                if((m.access & Opcodes.ACC_PUBLIC)!=0 && (m.access & Opcodes.ACC_STATIC)!=0) {
                    if(m.name.equals("main") && m.desc.equals("([Ljava/lang/String;)V")) kind="application";
                    else if((c.access & Opcodes.ACC_PUBLIC)!=0 && !c.name.contains("$")) kind="library";
                }
                if(("javax/servlet/http/HttpServlet".equals(c.superName) ||
                    "jakarta/servlet/http/HttpServlet".equals(c.superName)) &&
                    m.name.matches("do(Get|Post|Put|Delete|Head|Options|Trace)") &&
                    (m.access & (Opcodes.ACC_PUBLIC|Opcodes.ACC_PROTECTED))!=0 &&
                    (m.access & Opcodes.ACC_STATIC)==0) {
                    String pkg=c.superName.substring(0,c.superName.lastIndexOf('/')+1);
                    if(m.desc.equals("(L"+pkg+"HttpServletRequest;L"+pkg+"HttpServletResponse;)V"))
                        kind="callback";
                }
                if(kind!=null) {
                    int first=-1;
                    for(var ins:m.instructions) if(ins instanceof LineNumberNode n) {first=n.line;break;}
                    discovery.println(String.join("\t",kind,gav,sig,m.name,Integer.toString(first)));
                }
                continue;
            }
            if ((m.access & Opcodes.ACC_PUBLIC)!=0) publicMethods.add(sig);
            if ((m.access & Opcodes.ACC_STATIC)!=0 && m.name.equals("main")
                    && m.desc.equals("([Ljava/lang/String;)V")) mains.add(sig);
            if ((m.access & Opcodes.ACC_PROTECTED)!=0) protectedMethods.add(sig);
            var calls=new ArrayList<String>();
            descriptor(sig,m.desc);
            for(var block:m.tryCatchBlocks) risk(sig,block.type,false);
            int line=-1;
            for (var i:m.instructions) {
                if(i instanceof FieldInsnNode f) {risk(sig,f.owner,false); descriptor(sig,f.desc);}
                if(i instanceof TypeInsnNode t) risk(sig,t.desc,false);
                if(i instanceof MultiANewArrayInsnNode a) descriptor(sig,a.desc);
                if(i instanceof LdcInsnNode n && n.cst instanceof Type t) descriptor(sig,t.getDescriptor());
                if(i instanceof InvokeDynamicInsnNode) dynamic.add(sig);
                if(i instanceof LineNumberNode n) line=n.line;
                if(i instanceof MethodInsnNode call) {
                    risk(sig,call.owner,call.getOpcode()==Opcodes.INVOKEVIRTUAL ||
                        call.getOpcode()==Opcodes.INVOKEINTERFACE);
                    descriptor(sig,call.desc);
                    String dest=signature(call.owner,call.name,call.desc);
                    calls.add(dest);
                    if(!scoped && call.getOpcode()==Opcodes.INVOKESTATIC)
                        staticSites.computeIfAbsent(sig,k->new HashMap<>()).putIfAbsent(dest,line);
                }
            }
            asm.putIfAbsent(sig,calls);
        }
    }
    static boolean valid(String sig,String gav) {
        return asm.containsKey(sig) && Set.of(gav).equals(owners.get(sig.substring(1,sig.indexOf(':'))));
    }
    static Map<String,String> bfs(Map<String,? extends Collection<String>> edges,String root) {
        Map<String,String> parent = new LinkedHashMap<>();
        var q=new ArrayDeque<String>();
        q.add(root); parent.put(root,null);
        while (!q.isEmpty()) {
            String current=q.remove();
            if (!edges.containsKey(current)) continue;
            for (String next:edges.get(current)) if (!parent.containsKey(next)) {
                parent.put(next,current); q.add(next);
            }
        }
        return parent;
    }
    static String path(Map<String,String> parent,String sink) {
        var p=new LinkedList<String>();
        if (parent.containsKey(sink)) for(String s=sink;s!=null;s=parent.get(s)) p.addFirst(s);
        return String.join(" -> ",p);
    }
    public static void main(String[] args) throws Exception {
        var base=Path.of(args.length==0 ? "target" : args[0]);
        var locations=new ArrayList<String>();
        scoped=Files.exists(base.resolve("risks.tsv"));
        if(scoped) for(String line:Files.readAllLines(base.resolve("risks.tsv"))) {
            var fields=line.split("\t");
            (fields[0].equals("class")?hierarchy:dispatch).put(fields[1],fields[2]);
        }
        if(args.length>1 && args[1].equals("discover")) {
            inventory=new PrintWriter(Files.newBufferedWriter(base.resolve("owners.tsv")));
            discovery=new PrintWriter(Files.newBufferedWriter(base.resolve("methods.tsv")));
        }
        long start=System.nanoTime();
        for(String line:Files.readAllLines(base.resolve("locations.tsv"))) {
            var f=line.split("\\t");
            Path p=Path.of(f[1]);
            locations.add(p.toString());
            if(Files.isDirectory(p)) {
                try(var paths=Files.walk(p)) {
                    for(var file:paths.filter(x->x.toString().endsWith(".class")).toList())
                        read(Files.readAllBytes(file),f[0],p.relativize(file).toString().replace('\\','/'));
                }
            } else try(var jar=new JarFile(p.toFile())) {
                for(var entry:Collections.list(jar.entries())) {
                    if(!entry.getName().endsWith(".class") || entry.getName().startsWith("META-INF/")) continue;
                    try(var stream=jar.getInputStream(entry)){read(stream.readAllBytes(),f[0],entry.getName());}
                }
            }
        }
        if(discovery!=null) {
            discovery.close();
            inventory.close();
            if(discovery.checkError() || inventory.checkError()) throw new IOException("Incomplete inventory");
            return;
        }
        var out=new PrintWriter(Files.newBufferedWriter(base.resolve("analysis.tsv")),true);
        var audit=new PrintWriter(Files.newBufferedWriter(base.resolve("findings.tsv")));
        out.println("ASM\t"+owners.size()+"\t"+asm.size()+"\t"+(System.nanoTime()-start)/1e9);
        JavaView view=null;
        for(String entry:Files.readAllLines(base.resolve("roots.tsv"))) {
            var e=entry.split("\\t");
            String root=e[1];
            var direct=bfs(asm,root);
            var edges=new HashMap<String,Set<String>>();
            var chaMissing=new HashSet<String>();
            long now=System.nanoTime();
            boolean ok=false;
            try {
                boolean callback=e.length==3 && e[2].equals("callback") && protectedMethods.contains(root);
                if(e.length==3 && e[2].equals("main") && !mains.contains(root))
                    throw new IOException("Launcher main is not static");
                if(!valid(root,e[0])||!(publicMethods.contains(root)||callback)) throw new IOException("Invalid root");
                // No second engine can clear a direct uncertainty. Never infer a verdict from ASM alone.
                boolean diagnostic=args.length>1 && args[1].equals("diagnostic");
                boolean preflight=args.length>1 && args[1].equals("preflight");
                boolean ambiguous=!hierarchy.isEmpty() && direct.keySet().stream().anyMatch(m ->
                        risks.containsKey(m) || hierarchy.containsKey(m.substring(1,m.indexOf(':'))));
                if(diagnostic || ambiguous || (preflight && direct.keySet().stream()
                        .anyMatch(m->!asm.containsKey(m) || dynamic.contains(m)))) {
                    int gaps=findings(audit,root,direct,Map.of(),Set.of());
                    out.println("BLOCKED\t"+root+"\t"+direct.size()+"\t"+gaps+"\t"+
                        (ambiguous?"reachable class, hierarchy or dispatch ambiguity":"unresolved ASM evidence"));
                    continue;
                }
                if(view==null) view=new JavaView(new JavaClassPathAnalysisInputLocation(
                    String.join(File.pathSeparator,locations),SourceType.Application));
                var ids=view.getIdentifierFactory();
                var r=ids.parseMethodSignature(root);
                view.getMethod(r).orElseThrow().getBody();
                var graph=new ClassHierarchyAnalysisAlgorithm(view).initialize(List.of(r));
                for(var m:graph.getMethodSignatures()) {
                    if(view.getMethod(m).isEmpty()) {
                        chaMissing.add(m.toString());
                        out.println("MISSING\t"+root+"\t"+m);
                    }
                    var calls=new TreeSet<String>();
                    for(var n:graph.callTargetsFrom(m)) calls.add(n.toString());
                    edges.put(m.toString(),calls);
                }
                ok=edges.containsKey(root);
            } catch(Exception | StackOverflowError ex) {
                out.println("FAILURE\t"+root+"\t"+ex.getClass().getSimpleName());
                if(!scoped) ex.printStackTrace();
            }
            var parent=bfs(edges,root);
            var all=new HashMap<>(parent);
            for(var method:edges.keySet()) all.putIfAbsent(method,null);
            int unresolved=findings(audit,root,direct,all,chaMissing);
            if(ok) out.println("CHA\t"+root+"\t"+edges.size()+"\t"+
                    edges.values().stream().mapToInt(Set::size).sum()+"\t"+unresolved+
                    "\t"+direct.size()+"\t"+(System.nanoTime()-now)/1e9);
            // Intersect edges before searching, not just the endpoints of two paths.
            var commonEdges=new HashMap<String,Set<String>>();
            for(var pair:edges.entrySet()) {
                var shared=new TreeSet<>(pair.getValue());
                shared.retainAll(asm.getOrDefault(pair.getKey(),List.of()));
                commonEdges.put(pair.getKey(),shared);
            }
            var common=bfs(commonEdges,root);
            if(!scoped && e.length==3 && e[2].equals("main")) {
                try(var gaps=Files.newBufferedWriter(base.resolve("gaps.tsv"),
                        StandardOpenOption.CREATE,StandardOpenOption.APPEND)) {
                    for(String engine:List.of("CHA","ASM")) {
                        var reached=engine.equals("CHA")?parent:direct;
                        for(String from:reached.keySet()) {
                            Collection<String> targets=engine.equals("CHA")
                                ?edges.getOrDefault(from,Set.of()):asm.getOrDefault(from,List.of());
                            for(String to:new TreeSet<>(targets)) {
                                if(!asm.containsKey(to)) {
                                    gaps.write(String.join("\t",engine,root,from,to));
                                    gaps.newLine();
                                }
                            }
                        }
                    }
                }
                for(String probe:Files.readAllLines(base.resolve("probes.tsv"))) {
                    out.println(String.join("\t","PROBE",root,probe,path(parent,probe),
                                path(direct,probe),path(common,probe)));
                }
            }
            var shown=new HashSet<String>();
            for(String line:Files.readAllLines(base.resolve("sinks.tsv"))) {
                var f=line.split("\\t");
                String sink=f[1], a=path(direct,sink), c=path(parent,sink);
                String prefix=sink.substring(0,sink.indexOf(':')+1);
                if(shown.add(prefix)) {
                    for(var method:parent.keySet()) {
                        if(method.startsWith(prefix) && direct.containsKey(method) && valid(method,f[0])) {
                            out.println(String.join("\t","CONTROL",root,path(parent,method),path(direct,method)));
                            break;
                        }
                    }
                }
                boolean resolved=false;
                try {
                    if(view!=null && valid(sink,f[0])) {
                        view.getMethod(view.getIdentifierFactory().parseMethodSignature(sink)).orElseThrow().getBody();
                        resolved=true;
                    }
                } catch(Exception ex) {ex.printStackTrace();}
                String status="UNVERIFIED";
                out.println(String.join("\t","COMMON",root,sink,path(common,sink)));
                Integer site=staticSites.getOrDefault(root,Map.of()).get(sink);
                if(site!=null) out.println(String.join("\t","STATIC",root,sink,site.toString()));
                if(ok && resolved) {
                    if(c.isEmpty() && a.isEmpty()) status="NO_PATH_FOUND";
                    else if(!c.isEmpty() && !a.isEmpty()) status="CANDIDATE_REACHABLE";
                }
                out.println(String.join("\t","RESULT",root,f[0],sink,status,c,a,String.valueOf(resolved)));
            }
        }
        audit.close();
        out.close();
        if(out.checkError() || audit.checkError()) throw new IOException("Incomplete analysis output");
    }
}
