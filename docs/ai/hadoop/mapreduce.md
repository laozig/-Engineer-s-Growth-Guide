# MapReduce

> [!NOTE]
> 本文档详细介绍了MapReduce的编程模型、工作原理、实现细节、优化技巧和应用场景，帮助读者深入理解Hadoop的分布式计算框架。

## 目录

- [概述](#概述)
- [编程模型](#编程模型)
- [工作原理](#工作原理)
- [作业执行流程](#作业执行流程)
- [数据流](#数据流)
- [Java实现](#java实现)
- [高级特性](#高级特性)
- [性能优化](#性能优化)
- [应用场景](#应用场景)
- [最佳实践](#最佳实践)

## 概述

MapReduce是一个用于大规模数据集并行处理的编程模型和软件框架，最初由Google在2004年提出，后由Apache Hadoop项目实现。它允许开发者在不了解分布式系统底层细节的情况下，编写能够在大型集群上高效运行的并行处理程序。

### 核心思想

MapReduce的核心思想可以概括为"分而治之"：
1. **分解问题**：将大规模数据处理问题分解为许多可以并行处理的小问题
2. **并行计算**：在多台机器上同时处理这些小问题
3. **结果合并**：将各个小问题的处理结果合并得到最终结果

### 设计目标

MapReduce框架的主要设计目标包括：

1. **可扩展性**：能够处理PB级别的数据集
2. **容错性**：能够处理节点故障
3. **易用性**：简化分布式程序编写
4. **灵活性**：适用于多种数据处理场景

### 优势与局限性

**优势**：
- 简单的编程模型
- 良好的可扩展性
- 内置的容错机制
- 适合批量数据处理

**局限性**：
- 不适合低延迟应用
- 不适合迭代算法
- 不适合复杂的DAG（有向无环图）工作流
- 输入输出通常需要存储在分布式文件系统中

## 编程模型

MapReduce编程模型主要包含两个阶段：Map阶段和Reduce阶段。

```mermaid
graph LR
    A[输入数据] --> B[Map阶段]
    B --> C[Shuffle阶段]
    C --> D[Reduce阶段]
    D --> E[输出结果]
```

### Map阶段

Map阶段将输入数据转换为中间键值对：

- **输入**：键值对 `<k1, v1>`
- **处理**：用户定义的map函数处理每个输入键值对，生成中间键值对
- **输出**：一组中间键值对 `<k2, v2>`

Map函数签名：
```java
void map(K1 key, V1 value, Context context) throws IOException, InterruptedException
```

### Shuffle阶段

Shuffle阶段是框架自动处理的，包括：

1. **分区**：根据键将Map输出分配到不同的Reducer
2. **排序**：在每个分区内按键排序
3. **合并**：将具有相同键的值分组
4. **传输**：将数据从Map任务节点传输到Reduce任务节点

### Reduce阶段

Reduce阶段合并中间结果产生最终输出：

- **输入**：键和相关值列表 `<k2, list(v2)>`
- **处理**：用户定义的reduce函数处理每个键和对应的值列表
- **输出**：最终结果键值对 `<k3, v3>`

Reduce函数签名：
```java
void reduce(K2 key, Iterable<V2> values, Context context) throws IOException, InterruptedException
```

### 完整流程示例

以单词计数（WordCount）为例：

1. **输入**：文本文件的行 `<行号, 文本行>`
2. **Map**：将每行分割为单词，输出 `<单词, 1>`
3. **Shuffle**：按单词分组，得到 `<单词, [1,1,1,...]>`
4. **Reduce**：计算每个单词的出现次数，输出 `<单词, 总次数>`

## 工作原理

MapReduce框架在Hadoop中的实现依赖于两个主要组件：

1. **JobTracker**（Hadoop 1.x）或**ResourceManager**和**ApplicationMaster**（Hadoop 2.x+）：负责作业调度和管理
2. **TaskTracker**（Hadoop 1.x）或**NodeManager**（Hadoop 2.x+）：负责在各个节点上执行具体任务

### Hadoop 1.x架构

```mermaid
graph TD
    A[客户端] --> B[JobTracker]
    B --> C[TaskTracker 1]
    B --> D[TaskTracker 2]
    B --> E[TaskTracker 3]
    C --> F[Map Task]
    C --> G[Reduce Task]
    D --> H[Map Task]
    D --> I[Reduce Task]
    E --> J[Map Task]
    E --> K[Reduce Task]
```

### Hadoop 2.x+架构（YARN）

```mermaid
graph TD
    A[客户端] --> B[ResourceManager]
    B --> C[NodeManager 1]
    B --> D[NodeManager 2]
    B --> E[NodeManager 3]
    F[ApplicationMaster] --> C
    F --> D
    F --> E
    C --> G[Container/Map Task]
    C --> H[Container/Reduce Task]
    D --> I[Container/Map Task]
    D --> J[Container/Reduce Task]
    E --> K[Container/Map Task]
    E --> L[Container/Reduce Task]
    B --> F
```

## 作业执行流程

MapReduce作业的执行涉及多个阶段和组件的协作：

### 作业提交

1. **客户端配置作业**：
   - 设置输入/输出路径
   - 指定Map/Reduce类
   - 配置作业参数

2. **作业提交**：
   - 客户端计算输入分片
   - 复制作业资源（JAR文件、配置文件）到HDFS
   - 提交作业到ResourceManager

### 作业初始化

1. **ResourceManager分配容器运行ApplicationMaster**
2. **ApplicationMaster初始化**：
   - 创建作业执行计划
   - 确定Map和Reduce任务数量
   - 请求资源运行任务

### 任务分配与执行

1. **ResourceManager分配容器**
2. **ApplicationMaster启动任务**：
   - 在分配的容器中启动Map/Reduce任务
   - 监控任务执行状态

3. **Map任务执行**：
   - 读取输入分片
   - 执行map函数
   - 将中间结果写入本地磁盘

4. **Shuffle过程**：
   - Map输出排序和分区
   - Reduce任务拉取数据
   - 合并排序

5. **Reduce任务执行**：
   - 执行reduce函数
   - 将结果写入HDFS

### 作业完成

1. **所有任务完成后，ApplicationMaster通知ResourceManager**
2. **清理临时文件**
3. **客户端获取作业结果**

## 数据流

MapReduce数据流包括输入、处理和输出三个主要阶段：

### 输入阶段

1. **InputFormat**：定义如何分割和读取输入数据
   - **TextInputFormat**：默认格式，按行读取文本
   - **KeyValueTextInputFormat**：按分隔符分割键值对
   - **SequenceFileInputFormat**：读取序列文件
   - **自定义InputFormat**：实现特定需求

2. **InputSplit**：输入数据的逻辑分片
   - 每个分片由一个Map任务处理
   - 分片大小由参数控制（默认等于HDFS块大小）
   - 分片计算考虑数据本地性

3. **RecordReader**：从分片读取记录
   - 将分片转换为键值对
   - 与InputFormat配合使用

### 处理阶段

1. **Mapper**：处理输入记录
   - 执行map函数
   - 输出中间键值对

2. **Partitioner**：决定中间键值对发送到哪个Reducer
   - 默认使用键的哈希值对Reducer数量取模
   - 可自定义以实现特定分区策略

3. **Combiner**（可选）：本地预聚合
   - 在Map端执行部分合并
   - 减少网络传输数据量

4. **Shuffle**：数据排序、传输和合并
   - Map端排序和分区
   - 网络传输
   - Reduce端合并

5. **Reducer**：处理分组后的数据
   - 执行reduce函数
   - 生成最终输出

### 输出阶段

1. **OutputFormat**：定义如何写入输出数据
   - **TextOutputFormat**：默认格式，写入文本文件
   - **SequenceFileOutputFormat**：写入序列文件
   - **自定义OutputFormat**：实现特定输出需求

2. **RecordWriter**：写入输出记录
   - 将键值对转换为输出格式
   - 写入目标存储系统

## Java实现

### WordCount示例

```java
import org.apache.hadoop.conf.Configuration;
import org.apache.hadoop.fs.Path;
import org.apache.hadoop.io.IntWritable;
import org.apache.hadoop.io.Text;
import org.apache.hadoop.mapreduce.Job;
import org.apache.hadoop.mapreduce.Mapper;
import org.apache.hadoop.mapreduce.Reducer;
import org.apache.hadoop.mapreduce.lib.input.FileInputFormat;
import org.apache.hadoop.mapreduce.lib.output.FileOutputFormat;

import java.io.IOException;
import java.util.StringTokenizer;

public class WordCount {

    public static class TokenizerMapper extends Mapper<Object, Text, Text, IntWritable> {
        private final static IntWritable one = new IntWritable(1);
        private Text word = new Text();

        @Override
        public void map(Object key, Text value, Context context) throws IOException, InterruptedException {
            StringTokenizer itr = new StringTokenizer(value.toString());
            while (itr.hasMoreTokens()) {
                word.set(itr.nextToken());
                context.write(word, one);
            }
        }
    }

    public static class IntSumReducer extends Reducer<Text, IntWritable, Text, IntWritable> {
        private IntWritable result = new IntWritable();

        @Override
        public void reduce(Text key, Iterable<IntWritable> values, Context context) 
                throws IOException, InterruptedException {
            int sum = 0;
            for (IntWritable val : values) {
                sum += val.get();
            }
            result.set(sum);
            context.write(key, result);
        }
    }

    public static void main(String[] args) throws Exception {
        Configuration conf = new Configuration();
        Job job = Job.getInstance(conf, "word count");
        job.setJarByClass(WordCount.class);
        job.setMapperClass(TokenizerMapper.class);
        job.setCombinerClass(IntSumReducer.class);
        job.setReducerClass(IntSumReducer.class);
        job.setOutputKeyClass(Text.class);
        job.setOutputValueClass(IntWritable.class);
        FileInputFormat.addInputPath(job, new Path(args[0]));
        FileOutputFormat.setOutputPath(job, new Path(args[1]));
        System.exit(job.waitForCompletion(true) ? 0 : 1);
    }
}
```

### 自定义数据类型

MapReduce支持自定义数据类型，但必须实现Hadoop的序列化接口：

```java
import org.apache.hadoop.io.Writable;

import java.io.DataInput;
import java.io.DataOutput;
import java.io.IOException;

public class Employee implements Writable {
    private int id;
    private String name;
    private double salary;

    // 必须提供无参构造函数
    public Employee() {}

    public Employee(int id, String name, double salary) {
        this.id = id;
        this.name = name;
        this.salary = salary;
    }

    // Getter和Setter方法
    // ...

    @Override
    public void write(DataOutput out) throws IOException {
        out.writeInt(id);
        out.writeUTF(name);
        out.writeDouble(salary);
    }

    @Override
    public void readFields(DataInput in) throws IOException {
        id = in.readInt();
        name = in.readUTF();
        salary = in.readDouble();
    }

    @Override
    public String toString() {
        return id + "\t" + name + "\t" + salary;
    }
}
```

### 二次排序示例

```java
import org.apache.hadoop.io.WritableComparable;
import org.apache.hadoop.io.WritableComparator;
import org.apache.hadoop.mapreduce.Partitioner;

// 复合键
public class CompositeKey implements WritableComparable<CompositeKey> {
    private int firstKey;
    private int secondKey;
    
    // 构造函数、getter/setter、write/readFields方法
    // ...
    
    @Override
    public int compareTo(CompositeKey o) {
        int result = Integer.compare(firstKey, o.firstKey);
        if (result == 0) {
            result = Integer.compare(secondKey, o.secondKey);
        }
        return result;
    }
}

// 自定义分区器
public class FirstKeyPartitioner extends Partitioner<CompositeKey, Object> {
    @Override
    public int getPartition(CompositeKey key, Object value, int numPartitions) {
        // 只按第一个键分区
        return Math.abs(key.getFirstKey() * 127) % numPartitions;
    }
}

// 自定义分组比较器
public class FirstKeyGroupingComparator extends WritableComparator {
    protected FirstKeyGroupingComparator() {
        super(CompositeKey.class, true);
    }
    
    @Override
    public int compare(WritableComparable a, WritableComparable b) {
        CompositeKey k1 = (CompositeKey) a;
        CompositeKey k2 = (CompositeKey) b;
        // 只按第一个键分组
        return Integer.compare(k1.getFirstKey(), k2.getFirstKey());
    }
}

// 在Job配置中设置
job.setPartitionerClass(FirstKeyPartitioner.class);
job.setGroupingComparatorClass(FirstKeyGroupingComparator.class);
```

## 高级特性

### 计数器

MapReduce提供计数器功能，用于收集作业执行统计信息：

```java
// 在Mapper或Reducer中使用内置计数器
context.getCounter(CounterGroup.MAPPER_COUNTERS, "NULL_FIELDS").increment(1);

// 定义自定义计数器枚举
public static enum CounterGroup {
    MAPPER_COUNTERS,
    REDUCER_COUNTERS
}

// 获取作业计数器
Counter counter = job.getCounters().findCounter(CounterGroup.MAPPER_COUNTERS, "NULL_FIELDS");
System.out.println("Counter: " + counter.getDisplayName() + " = " + counter.getValue());
```

### 分布式缓存

分布式缓存用于在任务执行前将小文件分发到集群节点：

```java
// 在作业配置中添加缓存文件
job.addCacheFile(new URI("/user/hadoop/lookup.txt#lookup.txt"));

// 在Mapper或Reducer中访问缓存文件
@Override
protected void setup(Context context) throws IOException, InterruptedException {
    URI[] cacheFiles = context.getCacheFiles();
    if (cacheFiles != null && cacheFiles.length > 0) {
        Path path = new Path("lookup.txt");
        BufferedReader reader = new BufferedReader(new FileReader(path.toString()));
        // 读取文件内容
        // ...
        reader.close();
    }
}
```

### 链式MapReduce

多个MapReduce作业可以链式执行：

```java
// 作业1
Job job1 = Job.getInstance(conf, "job1");
// 配置job1
// ...
job1.waitForCompletion(true);

// 作业2，使用作业1的输出作为输入
Job job2 = Job.getInstance(conf, "job2");
FileInputFormat.addInputPath(job2, new Path(args[1])); // job1的输出路径
FileOutputFormat.setOutputPath(job2, new Path(args[2]));
// 配置job2
// ...
job2.waitForCompletion(true);
```

### MultipleOutputs

MultipleOutputs允许Mapper或Reducer写入多个输出文件：

```java
import org.apache.hadoop.mapreduce.lib.output.MultipleOutputs;

// 在Reducer类中
private MultipleOutputs<Text, IntWritable> multipleOutputs;

@Override
protected void setup(Context context) throws IOException, InterruptedException {
    multipleOutputs = new MultipleOutputs<>(context);
}

@Override
public void reduce(Text key, Iterable<IntWritable> values, Context context) 
        throws IOException, InterruptedException {
    // 处理数据
    // ...
    
    // 根据条件写入不同输出
    if (someCondition) {
        multipleOutputs.write("output1", key, result);
    } else {
        multipleOutputs.write("output2", key, result);
    }
}

@Override
protected void cleanup(Context context) throws IOException, InterruptedException {
    multipleOutputs.close();
}

// 在Job配置中
MultipleOutputs.addNamedOutput(job, "output1", TextOutputFormat.class, Text.class, IntWritable.class);
MultipleOutputs.addNamedOutput(job, "output2", TextOutputFormat.class, Text.class, IntWritable.class);
```

## 性能优化

### Map阶段优化

1. **输入分片大小调整**
   - 合理设置分片大小，平衡并行度和启动开销
   - 配置参数：`mapreduce.input.fileinputformat.split.minsize`和`mapreduce.input.fileinputformat.split.maxsize`

2. **Map输出压缩**
   - 减少中间数据传输量
   ```java
   conf.setBoolean("mapreduce.map.output.compress", true);
   conf.setClass("mapreduce.map.output.compress.codec", SnappyCodec.class, CompressionCodec.class);
   ```

3. **Combiner使用**
   - 在Map端进行本地聚合，减少网络传输
   ```java
   job.setCombinerClass(IntSumReducer.class);
   ```

4. **JVM重用**
   - 减少JVM启动开销
   ```java
   conf.setInt("mapreduce.job.jvm.numtasks", 10);
   ```

### Shuffle阶段优化

1. **排序和合并参数调整**
   ```java
   conf.setInt("mapreduce.task.io.sort.mb", 200);  // 排序缓冲区大小
   conf.setInt("mapreduce.task.io.sort.factor", 100);  // 合并因子
   ```

2. **Shuffle缓冲区调整**
   ```java
   conf.setFloat("mapreduce.reduce.shuffle.input.buffer.percent", 0.7);
   conf.setInt("mapreduce.reduce.shuffle.merge.percent", 0.66);
   ```

3. **预抓取参数**
   ```java
   conf.setFloat("mapreduce.reduce.shuffle.memory.limit.percent", 0.25);
   ```

### Reduce阶段优化

1. **Reduce任务数量**
   - 根据数据量和集群规模设置合适的Reduce任务数
   ```java
   job.setNumReduceTasks(10);
   ```

2. **Reduce内存使用**
   ```java
   conf.setFloat("mapreduce.reduce.memory.mb", 4096);
   ```

3. **输出压缩**
   ```java
   FileOutputFormat.setCompressOutput(job, true);
   FileOutputFormat.setOutputCompressorClass(job, GzipCodec.class);
   ```

### 数据倾斜处理

1. **自定义分区器**
   - 实现更均匀的数据分布
   ```java
   job.setPartitionerClass(CustomPartitioner.class);
   ```

2. **随机键前缀**
   - 在Map阶段为热点键添加随机前缀
   - 在Reduce阶段去除前缀并二次聚合

3. **单独处理倾斜键**
   - 识别倾斜键并单独处理

## 应用场景

### 日志分析

MapReduce非常适合处理大规模日志数据：

1. **访问日志分析**
   - 统计PV/UV
   - 分析用户行为路径
   - 识别热门内容

2. **错误日志分析**
   - 统计错误类型和频率
   - 识别异常模式
   - 关联错误事件

### ETL处理

MapReduce可用于数据抽取、转换和加载：

1. **数据清洗**
   - 去除无效记录
   - 修复或填充缺失值
   - 标准化数据格式

2. **数据转换**
   - 字段提取和重组
   - 数据类型转换
   - 数据聚合和汇总

3. **数据集成**
   - 合并多源数据
   - 解决数据冲突
   - 构建统一数据视图

### 机器学习

MapReduce可用于实现某些机器学习算法：

1. **特征提取**
   - 文本特征提取
   - 统计特征计算
   - 特征选择

2. **模型训练**
   - 朴素贝叶斯
   - K-means聚类
   - 关联规则挖掘

### 图处理

MapReduce可用于处理大规模图数据：

1. **图分析**
   - 度分布统计
   - 连通分量识别
   - 路径计算

2. **图算法**
   - PageRank
   - 最短路径
   - 社区发现

## 最佳实践

### 程序设计

1. **使用适当的键和值类型**
   - 选择合适的Writable实现
   - 对于复杂对象，实现自定义Writable

2. **减少对象创建**
   - 重用对象而不是每次创建新对象
   - 在setup方法中初始化对象

3. **使用Combiner**
   - 确保Combiner操作满足结合律和交换律
   - 减少网络传输数据量

4. **避免ReduceSideJoin**
   - 使用分布式缓存加载小表
   - 考虑MapSideJoin减少shuffle开销

### 作业配置

1. **设置适当的Reduce任务数**
   - 一般为0.95 * 集群槽位数
   - 考虑输出数据量和文件数量需求

2. **合理设置内存参数**
   - 避免内存溢出
   - 根据数据特点调整排序和缓冲区参数

3. **启用推测执行**
   - 处理"落后者"问题
   ```java
   conf.setBoolean("mapreduce.map.speculative", true);
   conf.setBoolean("mapreduce.reduce.speculative", true);
   ```

4. **设置适当的超时时间**
   ```java
   conf.setInt("mapreduce.task.timeout", 600000);  // 10分钟
   ```

### 调试与监控

1. **使用计数器**
   - 跟踪关键指标
   - 识别异常情况

2. **启用详细日志**
   ```java
   conf.set("mapreduce.map.log.level", "DEBUG");
   conf.set("mapreduce.reduce.log.level", "DEBUG");
   ```

3. **本地模式调试**
   ```java
   conf.set("mapreduce.framework.name", "local");
   ```

4. **监控作业进度**
   - 使用Web UI监控作业执行
   - 分析任务执行时间分布 