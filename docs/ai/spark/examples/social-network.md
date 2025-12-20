# 社交网络分析示例

本示例展示如何使用Spark GraphX进行社交网络分析，包括用户关系图构建、社区发现和影响力分析。

## 功能特点

- 社交网络图构建
- 社区检测和分析
- 用户影响力计算
- 关系推荐

## 代码实现

### 1. 图构建

```scala
import org.apache.spark.sql.SparkSession
import org.apache.spark.graphx._
import org.apache.spark.rdd.RDD

object GraphBuilder {
  case class User(
    id: Long,
    name: String,
    age: Int,
    gender: String,
    location: String,
    interests: Seq[String]
  )
  
  case class Relationship(
    srcId: Long,
    dstId: Long,
    relationship: String,
    weight: Double,
    timestamp: Long
  )
  
  def main(args: Array[String]): Unit = {
    val spark = SparkSession.builder()
      .appName("Social Network Analysis")
      .getOrCreate()
    
    import spark.implicits._
    
    // 读取用户数据
    val users: RDD[(VertexId, User)] = spark.read
      .parquet("data/users.parquet")
      .as[User]
      .rdd
      .map(user => (user.id, user))
    
    // 读取关系数据
    val relationships: RDD[Edge[Relationship]] = spark.read
      .parquet("data/relationships.parquet")
      .as[Relationship]
      .rdd
      .map(rel => Edge(rel.srcId, rel.dstId, rel))
    
    // 构建图
    val graph = Graph(users, relationships)
  }
}
```

### 2. 社区检测

```scala
object CommunityDetection {
  def detectCommunities(graph: Graph[User, Relationship]): Graph[VertexId, Relationship] = {
    // 使用Label Propagation算法
    val lpa = graph.pregel(
      initialMsg = graph.vertices.map(_._1).min,
      maxIterations = 10,
      activeDirection = EdgeDirection.Out
    )(
      // Vertex Program
      (id, attr, msg) => msg,
      // Send Message
      triplet => {
        if (triplet.srcAttr < triplet.dstAttr) {
          Iterator((triplet.dstId, triplet.srcAttr))
        } else {
          Iterator.empty
        }
      },
      // Merge Message
      (a, b) => math.min(a, b)
    )
    
    // 计算社区统计信息
    val communityStats = lpa.vertices
      .map { case (_, communityId) => (communityId, 1L) }
      .reduceByKey(_ + _)
    
    lpa
  }
  
  def analyzeCommunities(communities: Graph[VertexId, Relationship]): Unit = {
    // 计算社区大小分布
    val communitySizes = communities.vertices
      .map { case (_, communityId) => (communityId, 1) }
      .reduceByKey(_ + _)
      .sortBy(-_._2)
    
    // 计算社区密度
    val communityDensity = communities.edges
      .map { edge =>
        val srcCommunity = communities.vertices.lookup(edge.srcId).head
        val dstCommunity = communities.vertices.lookup(edge.dstId).head
        ((srcCommunity, dstCommunity), 1)
      }
      .reduceByKey(_ + _)
  }
}
```

### 3. 影响力分析

```scala
object InfluenceAnalysis {
  def calculateInfluence(graph: Graph[User, Relationship]): RDD[(VertexId, Double)] = {
    // 计算PageRank
    val pageRank = graph.pageRank(0.85)
    
    // 计算度中心性
    val degreeCentrality = graph.degrees
    
    // 计算介数中心性
    val betweennessCentrality = calculateBetweenness(graph)
    
    // 综合影响力分数
    val influenceScores = pageRank.vertices.join(degreeCentrality)
      .map { case (id, (pr, degree)) =>
        val bc = betweennessCentrality.lookup(id).headOption.getOrElse(0.0)
        (id, 0.4 * pr + 0.3 * degree + 0.3 * bc)
      }
    
    influenceScores
  }
  
  def calculateBetweenness(graph: Graph[User, Relationship]): VertexRDD[Double] = {
    // 实现介数中心性计算
    // 使用最短路径算法
    val shortestPaths = graph.shortestPaths(landmarks)
    
    // 计算通过每个节点的最短路径数量
    val pathCounts = shortestPaths.aggregateMessages[Double](
      ctx => {
        // 发送消息逻辑
      },
      (a, b) => a + b
    )
    
    pathCounts
  }
}
```

### 4. 关系推荐

```scala
object RelationshipRecommendation {
  def recommendFriends(graph: Graph[User, Relationship]): RDD[(VertexId, Seq[(VertexId, Double)])] = {
    // 计算二度关系
    val twoHopNeighbors = graph.aggregateMessages[Map[VertexId, Double]](
      ctx => {
        // 发送邻居信息
        ctx.sendToDst(Map(ctx.srcId -> ctx.attr.weight))
        ctx.sendToSrc(Map(ctx.dstId -> ctx.attr.weight))
      },
      (a, b) => {
        // 合并邻居信息
        a ++ b.map { case (k, v) => k -> (v + a.getOrElse(k, 0.0)) }
      }
    )
    
    // 计算推荐分数
    val recommendations = twoHopNeighbors.mapValues { neighbors =>
      // 过滤已有关系
      val existingFriends = graph.edges
        .filter(_.srcId == neighbors.head._1)
        .map(_.dstId)
        .collect()
        .toSet
      
      neighbors
        .filterKeys(!existingFriends.contains(_))
        .toSeq
        .sortBy(-_._2)
        .take(10)
    }
    
    recommendations
  }
  
  def calculateSimilarity(user1: User, user2: User): Double = {
    // 计算用户相似度
    val interestSimilarity = user1.interests.intersect(user2.interests).size.toDouble /
      user1.interests.union(user2.interests).size
    
    val locationSimilarity = if (user1.location == user2.location) 1.0 else 0.0
    
    0.7 * interestSimilarity + 0.3 * locationSimilarity
  }
}
```

### 5. 图分析和可视化

```scala
object GraphAnalysis {
  def analyzeGraph(graph: Graph[User, Relationship]): Unit = {
    // 计算图统计信息
    val stats = graph.ops.collectStats()
    
    // 计算连通分量
    val components = graph.connectedComponents()
    
    // 计算平均路径长度
    val averagePathLength = graph.ops.averagePathLength()
    
    // 生成图可视化数据
    val visualizationData = graph.vertices.map { case (id, user) =>
      Map(
        "id" -> id,
        "label" -> user.name,
        "properties" -> Map(
          "age" -> user.age,
          "gender" -> user.gender,
          "location" -> user.location
        )
      )
    }
  }
}
```

## 配置说明

```properties
# application.conf
graph.data.path=/path/to/graph/data
community.max_iterations=10
pagerank.damping_factor=0.85
recommendation.max_recommendations=10
visualization.output.path=/path/to/viz
```

## 运行方式

1. 构建图
```bash
spark-submit \
  --class com.example.SocialNetworkAnalysis \
  --master yarn \
  --deploy-mode cluster \
  --executor-memory 8g \
  target/social-network-1.0.jar build
```

2. 运行分析
```bash
spark-submit \
  --class com.example.SocialNetworkAnalysis \
  --master yarn \
  --deploy-mode cluster \
  target/social-network-1.0.jar analyze
```

## 性能优化

1. 图分区优化
```scala
// 使用EdgePartition2D
graph.partitionBy(PartitionStrategy.EdgePartition2D)

// 缓存图数据
graph.cache()
```

2. 消息传递优化
```scala
// 使用累加器
val messageAccumulator = sc.longAccumulator("messageCount")

// 优化消息大小
case class CompactMessage(id: Long, score: Float)
```

3. 存储优化
```scala
// 压缩边属性
graph.mapEdges(e => compact(e.attr))

// 使用广播变量
val broadcastUsers = sc.broadcast(users.collect().toMap)
```

## 监控指标

1. 图指标
   - 节点数量
   - 边数量
   - 平均度数
   - 图密度

2. 性能指标
   - 计算时间
   - 内存使用
   - 消息数量
   - 分区平衡度

## 注意事项

1. 数据处理
   - 处理重复边
   - 验证图连通性
   - 处理孤立节点

2. 算法选择
   - 考虑图规模
   - 权衡精度和效率
   - 增量计算支持

3. 可扩展性
   - 动态图更新
   - 新算法集成
   - 可视化支持 