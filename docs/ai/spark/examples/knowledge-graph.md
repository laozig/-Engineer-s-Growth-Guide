# 知识图谱示例

本示例展示如何使用Spark构建和分析知识图谱，包括实体关系提取、图谱构建和关系推理。

## 功能特点

- 实体和关系提取
- 知识图谱构建
- 关系推理
- 知识查询

## 代码实现

### 1. 实体关系提取

```scala
import org.apache.spark.sql.SparkSession
import org.apache.spark.ml.feature._
import org.apache.spark.sql.functions._

object EntityRelationExtraction {
  case class Entity(
    id: String,
    name: String,
    type: String,
    properties: Map[String, String]
  )
  
  case class Relation(
    sourceId: String,
    targetId: String,
    type: String,
    properties: Map[String, String]
  )
  
  def main(args: Array[String]): Unit = {
    val spark = SparkSession.builder()
      .appName("Knowledge Graph")
      .getOrCreate()
    
    import spark.implicits._
    
    // 读取文本数据
    val textDF = spark.read
      .text("data/corpus/")
      .select($"value".as("text"))
    
    // NLP预处理
    val pipeline = new Pipeline().setStages(Array(
      new Tokenizer()
        .setInputCol("text")
        .setOutputCol("tokens"),
      new StopWordsRemover()
        .setInputCol("tokens")
        .setOutputCol("filtered"),
      new Word2Vec()
        .setInputCol("filtered")
        .setOutputCol("features")
        .setVectorSize(100)
    ))
    
    val processedDF = pipeline.fit(textDF).transform(textDF)
  }
  
  def extractEntities(text: String): Seq[Entity] = {
    // 实现实体提取逻辑
    // 使用NER模型识别实体
  }
  
  def extractRelations(text: String, entities: Seq[Entity]): Seq[Relation] = {
    // 实现关系提取逻辑
    // 使用依存句法分析等方法
  }
}
```

### 2. 图谱构建

```scala
import org.apache.spark.graphx._

object GraphConstruction {
  def buildGraph(
    entities: RDD[Entity],
    relations: RDD[Relation]
  ): Graph[Entity, Relation] = {
    // 构建顶点RDD
    val vertices: RDD[(VertexId, Entity)] = entities.map { entity =>
      (entity.id.hashCode.toLong, entity)
    }
    
    // 构建边RDD
    val edges: RDD[Edge[Relation]] = relations.map { relation =>
      Edge(
        relation.sourceId.hashCode.toLong,
        relation.targetId.hashCode.toLong,
        relation
      )
    }
    
    // 创建图
    val graph = Graph(vertices, edges)
    
    // 验证图的完整性
    validateGraph(graph)
    
    graph
  }
  
  def validateGraph(graph: Graph[Entity, Relation]): Unit = {
    // 检查孤立节点
    val isolatedVertices = graph.degrees.filter(_._2 == 0)
    
    // 检查关系完整性
    val invalidEdges = graph.edges.filter { edge =>
      !graph.vertices.map(_._1).collect().contains(edge.srcId) ||
      !graph.vertices.map(_._1).collect().contains(edge.dstId)
    }
  }
}
```

### 3. 关系推理

```scala
object RelationInference {
  def inferRelations(graph: Graph[Entity, Relation]): Graph[Entity, Relation] = {
    // 实现传递关系推理
    val transitiveRelations = graph.triplets.flatMap { triplet =>
      if (isTransitive(triplet.attr.type)) {
        // 查找可传递的关系
        val indirectRelations = graph.edges.filter { edge =>
          edge.srcId == triplet.dstId
        }.map { edge =>
          Edge(
            triplet.srcId,
            edge.dstId,
            createInferredRelation(triplet.attr, edge.attr)
          )
        }
        indirectRelations
      } else {
        Iterator.empty
      }
    }
    
    // 实现对称关系推理
    val symmetricRelations = graph.triplets.flatMap { triplet =>
      if (isSymmetric(triplet.attr.type)) {
        Iterator(Edge(
          triplet.dstId,
          triplet.srcId,
          createSymmetricRelation(triplet.attr)
        ))
      } else {
        Iterator.empty
      }
    }
    
    // 合并推理结果
    val inferredEdges = graph.edges
      .union(transitiveRelations)
      .union(symmetricRelations)
      .distinct()
    
    Graph(graph.vertices, inferredEdges)
  }
  
  def isTransitive(relationType: String): Boolean = {
    // 定义传递关系类型
    Set("is_part_of", "belongs_to", "contains").contains(relationType)
  }
  
  def isSymmetric(relationType: String): Boolean = {
    // 定义对称关系类型
    Set("similar_to", "related_to", "collaborates_with").contains(relationType)
  }
}
```

### 4. 知识查询

```scala
object KnowledgeQuery {
  def queryEntities(
    graph: Graph[Entity, Relation],
    conditions: Map[String, String]
  ): RDD[Entity] = {
    // 按条件查询实体
    graph.vertices.filter { case (_, entity) =>
      conditions.forall { case (key, value) =>
        entity.properties.get(key).contains(value)
      }
    }.map(_._2)
  }
  
  def queryRelations(
    graph: Graph[Entity, Relation],
    sourceType: String,
    relationType: String,
    targetType: String
  ): RDD[Relation] = {
    // 查询特定类型的关系
    graph.triplets.filter { triplet =>
      triplet.srcAttr.type == sourceType &&
      triplet.attr.type == relationType &&
      triplet.dstAttr.type == targetType
    }.map(_.attr)
  }
  
  def findPath(
    graph: Graph[Entity, Relation],
    sourceId: VertexId,
    targetId: VertexId
  ): Seq[Edge[Relation]] = {
    // 实现最短路径查找
    val shortestPaths = graph.shortestPaths(Seq(sourceId))
    
    // 重建路径
    reconstructPath(shortestPaths, sourceId, targetId)
  }
}
```

### 5. 图谱分析

```scala
object GraphAnalysis {
  def analyzeGraph(graph: Graph[Entity, Relation]): Unit = {
    // 计算实体重要性
    val pageRank = graph.pageRank(0.85).vertices
    
    // 发现实体社区
    val communities = graph.connectedComponents().vertices
    
    // 分析关系分布
    val relationDistribution = graph.edges
      .map(_.attr.type)
      .countByValue()
    
    // 计算图谱统计信息
    val stats = Map(
      "entityCount" -> graph.vertices.count(),
      "relationCount" -> graph.edges.count(),
      "entityTypes" -> graph.vertices.map(_._2.type).distinct().count(),
      "relationTypes" -> graph.edges.map(_.attr.type).distinct().count()
    )
  }
}
```

## 配置说明

```properties
# application.conf
data.corpus.path=/path/to/corpus
graph.output.path=/path/to/graph
nlp.language=zh
inference.max_depth=3
query.cache_size=1000
```

## 运行方式

1. 构建图谱
```bash
spark-submit \
  --class com.example.KnowledgeGraph \
  --master yarn \
  --deploy-mode cluster \
  --executor-memory 8g \
  target/knowledge-graph-1.0.jar build
```

2. 运行查询
```bash
spark-submit \
  --class com.example.KnowledgeGraph \
  --master yarn \
  --deploy-mode cluster \
  target/knowledge-graph-1.0.jar query
```

## 性能优化

1. 实体提取优化
```scala
// 使用广播变量
val entityPatterns = sc.broadcast(loadPatterns())

// 批量处理
.repartition(200)
.mapPartitions(processBatch)
```

2. 图操作优化
```scala
// 优化分区策略
graph.partitionBy(PartitionStrategy.EdgePartition2D)

// 缓存频繁访问的数据
graph.cache()
```

3. 查询优化
```scala
// 索引构建
val entityIndex = graph.vertices.map {
  case (id, entity) => (entity.type, id)
}.cache()

// 查询计划优化
.checkpoint()
.persist(StorageLevel.MEMORY_AND_DISK)
```

## 监控指标

1. 构建指标
   - 实体提取准确率
   - 关系提取准确率
   - 处理速度
   - 资源使用率

2. 查询指标
   - 查询响应时间
   - 查询准确率
   - 缓存命中率
   - 内存使用情况

## 注意事项

1. 数据质量
   - 实体去重
   - 关系验证
   - 属性规范化

2. 扩展性
   - 新实体类型
   - 新关系类型
   - 推理规则

3. 维护更新
   - 增量更新
   - 版本控制
   - 数据备份 