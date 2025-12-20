# Spark Core RDD 转换操作示例

本示例展示 Spark Core 中常用的 RDD 转换操作及其使用场景。

## 功能特点

- 基础转换操作
- 键值对转换
- 集合操作
- 自定义分区

## 代码实现

### 1. 基础转换操作

```scala
import org.apache.spark.{SparkConf, SparkContext}

object BasicTransformations {
  def main(args: Array[String]): Unit = {
    val conf = new SparkConf().setAppName("RDD Transformations")
    val sc = new SparkContext(conf)
    
    try {
      // 创建RDD
      val numbers = sc.parallelize(1 to 100)
      
      // map转换
      val doubled = numbers.map(_ * 2)
      
      // flatMap转换
      val strings = sc.parallelize(List("hello spark", "hello world"))
      val words = strings.flatMap(_.split(" "))
      
      // filter转换
      val evenNumbers = numbers.filter(_ % 2 == 0)
      
      // distinct去重
      val distinctWords = words.distinct()
      
      // sample采样
      val sampled = numbers.sample(withReplacement = false, fraction = 0.1)
      
    } finally {
      sc.stop()
    }
  }
}
```

### 2. 键值对转换

```scala
object PairTransformations {
  def main(args: Array[String]): Unit = {
    val sc = new SparkContext(new SparkConf().setAppName("Pair RDD"))
    
    try {
      // 创建键值对RDD
      val pairs = sc.parallelize(List(
        ("a", 1), ("b", 2), ("a", 3), ("b", 4)
      ))
      
      // groupByKey分组
      val grouped = pairs.groupByKey()
      // 结果: ("a", [1, 3]), ("b", [2, 4])
      
      // reduceByKey聚合
      val reduced = pairs.reduceByKey(_ + _)
      // 结果: ("a", 4), ("b", 6)
      
      // aggregateByKey聚合
      val aggregated = pairs.aggregateByKey(0)(
        (acc, value) => acc + value,  // 分区内聚合
        (acc1, acc2) => acc1 + acc2   // 分区间聚合
      )
      
      // combineByKey复杂聚合
      val combined = pairs.combineByKey(
        (v: Int) => (v, 1),                    // 创建累加器
        (acc: (Int, Int), v: Int) =>           // 分区内累加
          (acc._1 + v, acc._2 + 1),
        (acc1: (Int, Int), acc2: (Int, Int)) => // 分区间合并
          (acc1._1 + acc2._1, acc1._2 + acc2._2)
      ).mapValues(acc => acc._1.toDouble / acc._2)  // 计算平均值
      
      // mapValues转换值
      val mappedValues = pairs.mapValues(_ * 2)
      
      // flatMapValues展开值
      val flatMapped = pairs.flatMapValues(x => List(x, x * 2))
      
    } finally {
      sc.stop()
    }
  }
}
```

### 3. 集合操作

```scala
object SetOperations {
  def main(args: Array[String]): Unit = {
    val sc = new SparkContext(new SparkConf().setAppName("Set Operations"))
    
    try {
      val rdd1 = sc.parallelize(1 to 10)
      val rdd2 = sc.parallelize(5 to 15)
      
      // union并集
      val unionRDD = rdd1.union(rdd2)
      
      // intersection交集
      val intersectionRDD = rdd1.intersection(rdd2)
      
      // subtract差集
      val subtractRDD = rdd1.subtract(rdd2)
      
      // cartesian笛卡尔积
      val cartesianRDD = rdd1.cartesian(rdd2)
      
      // zip配对
      val zippedRDD = rdd1.zip(rdd2)
      
      // cogroup分组连接
      val pairs1 = sc.parallelize(List(("a", 1), ("b", 2)))
      val pairs2 = sc.parallelize(List(("a", 3), ("a", 4)))
      val cogrouped = pairs1.cogroup(pairs2)
      
    } finally {
      sc.stop()
    }
  }
}
```

### 4. 自定义分区

```scala
import org.apache.spark.Partitioner

object CustomPartitioning {
  // 自定义分区器
  class CustomPartitioner(partitions: Int) extends Partitioner {
    override def numPartitions: Int = partitions
    
    override def getPartition(key: Any): Int = {
      val k = key.hashCode()
      Math.abs(k % numPartitions)
    }
  }
  
  def main(args: Array[String]): Unit = {
    val sc = new SparkContext(new SparkConf().setAppName("Custom Partitioning"))
    
    try {
      val pairs = sc.parallelize(List(
        ("a", 1), ("b", 2), ("c", 3), ("d", 4)
      ))
      
      // 使用自定义分区器
      val customPartitioned = pairs.partitionBy(new CustomPartitioner(2))
      
      // 保持分区
      val processed = customPartitioned
        .mapPartitions { iter =>
          // 分区内处理
          iter.map { case (k, v) => (k, v * 2) }
        }
        .partitionBy(new CustomPartitioner(2))
      
      // 分区操作
      val partitionSums = processed.mapPartitionsWithIndex { (idx, iter) =>
        val sum = iter.map(_._2).sum
        Iterator((idx, sum))
      }
      
    } finally {
      sc.stop()
    }
  }
}
```

## 配置说明

```properties
# spark-defaults.conf
spark.default.parallelism=10
spark.shuffle.partitions=10
spark.serializer=org.apache.spark.serializer.KryoSerializer
```

## 运行方式

1. 提交应用
```bash
spark-submit \
  --class com.example.RDDTransformations \
  --master yarn \
  --deploy-mode cluster \
  target/rdd-transformations-1.0.jar
```

2. 交互式运行
```bash
spark-shell --master yarn
```

## 性能优化

1. 分区优化
```scala
// 合并小分区
.coalesce(numPartitions)

// 重新分区
.repartition(numPartitions)
```

2. 缓存策略
```scala
// 内存缓存
.cache()

// 内存和磁盘缓存
.persist(StorageLevel.MEMORY_AND_DISK)
```

3. 序列化优化
```scala
// 注册自定义类
conf.registerKryoClasses(Array(
  classOf[CustomClass]
))
```

## 监控指标

1. RDD指标
   - 分区数量
   - 缓存状态
   - 序列化大小

2. 执行指标
   - 任务执行时间
   - 数据倾斜程度
   - 内存使用情况

## 注意事项

1. 转换选择
   - 避免使用groupByKey
   - 优先使用reduceByKey
   - 合理使用缓存

2. 性能考虑
   - 分区大小均衡
   - 避免数据倾斜
   - 减少shuffle操作

3. 开发建议
   - 链式调用优化
   - 复用共同转换
   - 及时清理缓存 