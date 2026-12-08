// slice3.sc — bounded interprocedural data-flow slicing over a Joern CPG.
//
// Input: a JSON manifest (array of {project, snapshot, language, commit, side, ranges, out_dir}); for every
// entry the CPG of `snapshot` is loaded (cached in ./workspace/<project>/cpg.bin), seeds are the identifiers /
// parameters / calls on the changed lines listed in `ranges`, and one slice JSON per seed group is written to `out_dir`.
//
// Usage: joern --script slice3.sc --param manifest=manifest.json --param maxDepth=3 [--param dirs=fwd|fwd,bwd]
import io.shiftleft.codepropertygraph.generated.nodes
import scala.collection.mutable
import scala.util.Try
import java.nio.file.{Files, Paths}
import java.nio.charset.StandardCharsets
import ujson._

case class LineRange(start: Int, end: Int)
case class Work(m: nodes.Method, seeds: List[nodes.StoredNode], depth: Int, dir: String, via: String, retStack: List[nodes.Call])
var USE_CDG = true   // also follow control-dependence edges
var SLICE_DIRS: List[String] = List("fwd")   // slice directions; set with --param dirs=fwd,bwd

val MAX_INTRA   = 3000    // nodes per function closure
val MAX_TOTAL   = 6000    // nodes per seed group
val MAX_FUNCS   = 40      // functions per seed group
val FANIN_MAX   = 8       // functions with more call sites than this are not expanded upwards
val MAX_CALLEES = 8       // resolved callees expanded per call (DOWN)
val NOISE_SEED  = "^(self|cls|this|tmp\\d+|_)$".r
val NOISE_FILE  = "(^|/)(tests?|testing)(/|$)|(^|/)test_[^/]*\\.py$|_test\\.py$".r
def isNoiseFile(f: String): Boolean = NOISE_FILE.findFirstIn(f).isDefined
val NOISE_CALL  = "^(import|__iter__|__next__|__enter__|__exit__|print|len|str|int|isinstance)$".r

// ".c++" sources are mirrored as "<name>.c++.cpp" by slice_prepare.py; match either spelling, report the real name.
def fileTailRegex(tail: String): String =
  ".*" + java.util.regex.Pattern.quote(tail.replace("\\", "/").stripPrefix("./")) + "(\\.cpp)?$"
def realName(f: String): String = if (f.endsWith(".c++.cpp")) f.dropRight(4) else f
def sanitize(s: String): String = s.replaceAll("[^A-Za-z0-9_\\$]", "_")
def inRanges(ln: Int, rs: List[LineRange]): Boolean = rs.exists(r => ln >= r.start && ln <= r.end)

def readRanges(path: String, side: String): Map[String, List[LineRange]] = {
  val j = ujson.read(new String(Files.readAllBytes(Paths.get(path)), StandardCharsets.UTF_8))
  j(side.toLowerCase).obj.map { case (file, arr) =>
    file -> arr.arr.map(e => LineRange(e("start").num.toInt, e("end").num.toInt)).toList
  }.toMap.filter(_._2.nonEmpty)
}

def methodOf(n: nodes.StoredNode): Option[nodes.Method] = n match {
  case c: nodes.CfgNode => Try(c.method).toOption
  case _                => None
}
def lineOf(n: nodes.StoredNode): Int = n match { case a: nodes.AstNode => a.lineNumber.getOrElse(-1); case _ => -1 }
def codeOf(n: nodes.StoredNode): String = n match { case a: nodes.AstNode => a.code; case _ => "" }

// ---- intra-procedural closure: dir = "fwd" follows REACHING_DEF/CDG out-edges, "bwd" follows in-edges ----
def neighbours(n: nodes.StoredNode, dir: String): List[nodes.StoredNode] =
  if (dir == "fwd") n._reachingDefOut.l ++ (if (USE_CDG) n._cdgOut.l else Nil)
  else               n._reachingDefIn.l  ++ (if (USE_CDG) n._cdgIn.l  else Nil)

def intraClosure(seeds: Iterable[nodes.StoredNode], m: nodes.Method, dir: String, visited: mutable.Set[(Long, String)]): List[nodes.StoredNode] = {
  val out = mutable.ListBuffer.empty[nodes.StoredNode]
  val q   = mutable.Queue.empty[nodes.StoredNode]
  seeds.foreach { s => if (!visited.contains((s.id, dir))) { visited += ((s.id, dir)); q.enqueue(s) } }
  while (q.nonEmpty && out.size < MAX_INTRA) {
    val n = q.dequeue(); out += n
    neighbours(n, dir).foreach { nb =>
      if (!visited.contains((nb.id, dir)) && methodOf(nb).exists(_.id == m.id)) { visited += ((nb.id, dir)); q.enqueue(nb) }
    }
  }
  out.toList
}

// ---- interprocedural driver ----
def sliceGroup(seedNodes: List[nodes.StoredNode], maxDepth: Int): (List[ujson.Obj], List[ujson.Obj], List[ujson.Obj]) = {
  val visited  = mutable.Set.empty[(Long, String)]
  val nodesOut = mutable.ListBuffer.empty[ujson.Obj]
  val funcsOut = mutable.ListBuffer.empty[ujson.Obj]
  val hopsOut  = mutable.ListBuffer.empty[ujson.Obj]
  val pq = new mutable.PriorityQueue[Work]()(using Ordering.by[Work, Int](_.depth).reverse)
  seedNodes.groupBy(methodOf).foreach { case (Some(m), ss) =>
    SLICE_DIRS.foreach(dir => pq.enqueue(Work(m, ss, 0, dir, "seed", Nil))); case _ => () }
  var total = 0
  while (pq.nonEmpty && total < MAX_TOTAL && funcsOut.size < MAX_FUNCS) {
    val Work(m, seeds, depth, dir, via, retStack) = pq.dequeue()
    val closure = intraClosure(seeds, m, dir, visited)
    if (closure.nonEmpty) {
      funcsOut += ujson.Obj("fullName" -> m.fullName, "name" -> m.name, "file" -> realName(m.filename), "depth" -> depth, "dir" -> dir, "via" -> via)
      closure.foreach { n =>
        nodesOut += ujson.Obj("lineNumber" -> lineOf(n).toString, "label" -> n.label, "code" -> codeOf(n),
                              "file" -> realName(m.filename), "method" -> m.name, "depth" -> depth, "dir" -> dir, "via" -> via)
      }
      total += closure.size
      val ids = closure.map(_.id).toSet
      def hop(kind: String, to: nodes.Method, c: nodes.Call, seeds2: List[nodes.StoredNode], newDepth: Int, stack: List[nodes.Call]): Unit =
        if (seeds2.nonEmpty && !isNoiseFile(to.filename)) {
          hopsOut += ujson.Obj("kind" -> kind, "dir" -> dir, "from" -> m.fullName, "to" -> to.fullName, "to_file" -> realName(to.filename),
                               "call" -> c.code, "call_line" -> lineOf(c), "depth" -> newDepth)
          pq.enqueue(Work(to, seeds2, newDepth, dir, s"$kind of ${m.name} ($dir) via `${c.code.take(60)}`@${lineOf(c)}", stack))
        }
      val hasReturn = closure.exists { case _: nodes.Return => true; case _: nodes.MethodReturn => true; case _ => false }
      val params    = closure.collect { case p: nodes.MethodParameterIn => p }
      if (dir == "fwd") {
        // argument in slice -> callee parameter
        if (depth < maxDepth)
          m.ast.isCall.filterNot(_.name.startsWith("<operator>")).filter(c => c.argument.exists(a => ids.contains(a.id))).l.foreach { c =>
            val taintedIdx = c.argument.filter(a => ids.contains(a.id)).map(_.argumentIndex).l.distinct
            c.callee.filterNot(_.isExternal).l.take(MAX_CALLEES).foreach { callee =>
              val ps: List[nodes.StoredNode] = taintedIdx.flatMap { i =>
                val direct = callee.parameter.index(i).l
                if (direct.nonEmpty) direct
                else if (i == 0) (callee.parameter.name("self").l ++ callee.parameter.name("this").l).take(1) else Nil }
              hop("callee", callee, c, ps, depth + 1, c :: retStack)
            }
          }
        // return in slice -> call site(s)
        if (hasReturn) retStack match {
          case cs :: rest => methodOf(cs).foreach(caller => hop("return", caller, cs, List(cs), depth, rest))
          case Nil if depth < maxDepth =>
            val callers = m.callIn.l
            if (callers.size <= FANIN_MAX) callers.foreach { cs => methodOf(cs).foreach(caller => hop("caller", caller, cs, List(cs), depth + 1, Nil)) }
          case _ => ()
        }
      } else {
        // call result in slice -> callee returns
        if (depth < maxDepth)
          m.ast.isCall.filterNot(_.name.startsWith("<operator>")).filter(c => ids.contains(c.id)).l.foreach { c =>
            c.callee.filterNot(_.isExternal).l.take(MAX_CALLEES).foreach { callee =>
              hop("callee", callee, c, callee.ast.isReturn.l ++ List(callee.methodReturn), depth + 1, c :: retStack) }
          }
        // parameter in slice -> matching argument at call site(s)
        if (params.nonEmpty) retStack match {
          case cs :: rest => methodOf(cs).foreach(caller => hop("return", caller, cs, params.flatMap(p => cs.argument.argumentIndex(p.index).l), depth, rest))
          case Nil if depth < maxDepth =>
            val callers = m.callIn.l
            if (callers.size <= FANIN_MAX) callers.foreach { cs => methodOf(cs).foreach { caller =>
              hop("caller", caller, cs, params.flatMap(p => cs.argument.argumentIndex(p.index).l), depth + 1, Nil) } }
          case _ => ()
        }
      }
    }
  }
  (nodesOut.toList, funcsOut.toList, hopsOut.toList)
}

// ---- seeds: identifiers / parameters / calls on changed lines, grouped by (function, name) ----
def collectSeedGroups(rangesByFile: Map[String, List[LineRange]]): List[(String, String, Int, List[nodes.StoredNode])] = {
  rangesByFile.toList.flatMap { case (fileTail, ranges) =>
    val pat = fileTailRegex(fileTail)
    def hit(n: nodes.AstNode) = n.lineNumber.exists(ln => inRanges(ln, ranges))
    val idents = cpg.identifier.where(_.file.name(pat)).l.filter(hit).filterNot(i => NOISE_SEED.matches(i.name))
    val params = cpg.method.where(_.file.name(pat)).parameter.l.filter(hit).filterNot(p => NOISE_SEED.matches(p.name))
    val calls  = cpg.call.where(_.file.name(pat)).l.filter(hit)
                   .filterNot(c => c.name.startsWith("<operator>") || NOISE_CALL.matches(c.name))
    val tagged =
      idents.map(i => (methodOf(i).map(_.fullName).getOrElse("?"), i.name, i: nodes.StoredNode)) ++
      params.map(p => (methodOf(p).map(_.fullName).getOrElse("?"), p.name, p: nodes.StoredNode)) ++
      calls.map(c  => (methodOf(c).map(_.fullName).getOrElse("?"), "call:" + c.name, c: nodes.StoredNode))
    tagged.groupBy(t => (t._1, t._2)).toList.map { case ((_, name), ts) =>
      val ns = ts.map(_._3)
      (fileTail, name, ns.map(lineOf).filter(_ > 0).minOption.getOrElse(-1), ns)
    }.sortBy(t => (t._3, t._2))
  }
}

def loadProject(project: String, snapshot: String, language: String): Unit = {
  if (Files.exists(Paths.get("workspace", project, "cpg.bin"))) { println(s"[cpg] reopening cached $project"); open(project) }
  else {
    println(s"[cpg] importing $snapshot as $project ($language)")
    language match {
      case "python" => importCode.python(snapshot, project)
      case "c"      => importCode.c(snapshot, project)
      case "java"   => importCode.java(snapshot, project)
      case _        => importCode(snapshot, project)
    }
  }
}

@main def exec(manifest: String, maxDepth: String, dirs: String = "fwd"): Unit = {
  val depth   = maxDepth.toInt
  SLICE_DIRS  = dirs.split(",").map(_.trim).filter(d => d == "fwd" || d == "bwd").toList
  println(s"[cfg] maxDepth=$depth dirs=${SLICE_DIRS.mkString(",")} cdg=$USE_CDG")
  val entries = ujson.read(new String(Files.readAllBytes(Paths.get(manifest)), StandardCharsets.UTF_8)).arr.toList
  entries.groupBy(_("project").str).toList.sortBy(_._1).foreach { case (project, es) =>
    loadProject(project, es.head("snapshot").str, es.head("language").str)
    println(s"[cpg] $project: files=${cpg.file.size} methods=${cpg.method.size}")
    es.foreach { e =>
      val side   = e("side").str
      val outDir = Paths.get(e("out_dir").str); Files.createDirectories(outDir)
      val ranges = readRanges(e("ranges").str, side)
      val groups = collectSeedGroups(ranges)
      println(s"[${e("commit").str.take(10)} $side] ${ranges.size} changed files -> ${groups.size} seed groups")
      groups.foreach { case (fileTail, name, first, ns) =>
        val (nodesJ, funcsJ, hopsJ) = sliceGroup(ns, depth)
        val obj = ujson.Obj(
          "analysis"        -> ujson.Obj("identifier" -> name, "file_name" -> fileTail, "line" -> first, "max_depth" -> depth, "seed_count" -> ns.size),
          "firstLayer"      -> ujson.Arr(nodesJ*),
          "firstLayerCount" -> nodesJ.size,
          "functions"       -> ujson.Arr(funcsJ*),
          "hops"            -> ujson.Arr(hopsJ*))
        Files.writeString(outDir.resolve(s"${sanitize(name)}_${first}.json"), ujson.write(obj, indent = 2))
        println(s"    ${name}@${first}: ${nodesJ.size} nodes, ${funcsJ.size} functions, ${hopsJ.size} hops")
      }
    }
    close(project)
  }
  println("slice3 done")
}
