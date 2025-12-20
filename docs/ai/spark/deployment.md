# Spark部署与运维指南

本文档详细介绍Apache Spark的部署方案、配置管理和运维实践，帮助运维人员和开发者搭建和维护Spark集群。

## 部署模式

### 本地模式

```bash
# 启动本地Spark Shell
./bin/spark-shell --master local[*]

# 提交本地应用
./bin/spark-submit \
  --class org.example.SparkApp \
  --master local[4] \
  myapp.jar
```

### Standalone模式

```bash
# 启动Master
./sbin/start-master.sh

# 启动Worker
./sbin/start-slave.sh spark://master:7077

# 提交应用
./bin/spark-submit \
  --class org.example.SparkApp \
  --master spark://master:7077 \
  --executor-memory 20G \
  --total-executor-cores 100 \
  myapp.jar
```

### YARN模式

```bash
# 客户端模式
./bin/spark-submit \
  --class org.example.SparkApp \
  --master yarn \
  --deploy-mode client \
  --executor-memory 20G \
  --num-executors 50 \
  myapp.jar

# 集群模式
./bin/spark-submit \
  --class org.example.SparkApp \
  --master yarn \
  --deploy-mode cluster \
  --executor-memory 20G \
  --num-executors 50 \
  myapp.jar
```

### Kubernetes模式

```bash
# 提交到Kubernetes集群
./bin/spark-submit \
  --master k8s://https://kubernetes-master:443 \
  --deploy-mode cluster \
  --name spark-pi \
  --class org.apache.spark.examples.SparkPi \
  --conf spark.executor.instances=5 \
  --conf spark.kubernetes.container.image=<spark-image> \
  local:///path/to/examples.jar
```

## 配置管理

### 核心配置

```properties
# spark-defaults.conf
spark.master                     spark://master:7077
spark.executor.memory           20g
spark.driver.memory             4g
spark.executor.cores            4
spark.cores.max                100
spark.executor.instances        50
```

### 内存配置

```properties
# 内存管理
spark.memory.fraction           0.6
spark.memory.storageFraction   0.5
spark.memory.offHeap.enabled   true
spark.memory.offHeap.size      2g

# GC配置
spark.executor.extraJavaOptions  -XX:+UseG1GC -XX:G1HeapRegionSize=32M
```

### 网络配置

```properties
# 网络相关
spark.network.timeout          120s
spark.rpc.message.maxSize     256
spark.rpc.askTimeout          120s
spark.rpc.lookupTimeout       120s
```

### 存储配置

```properties
# 存储相关
spark.local.dir               /data/spark/tmp
spark.shuffle.file.buffer     32k
spark.disk.spillFraction     0.8
```

## 监控与日志

### Spark UI

```properties
# Web UI配置
spark.ui.port                4040
spark.ui.retainedStages     1000
spark.ui.retainedJobs       1000
spark.ui.retainedTasks     100000
```

### 指标系统

```properties
# Metrics配置
spark.metrics.conf.*.sink.graphite.class=org.apache.spark.metrics.sink.GraphiteSink
spark.metrics.conf.*.sink.graphite.host=graphite.example.com
spark.metrics.conf.*.sink.graphite.port=2003
spark.metrics.conf.*.sink.graphite.period=10
```

### 日志配置

```properties
# log4j.properties
log4j.rootCategory=INFO, console
log4j.appender.console=org.apache.log4j.ConsoleAppender
log4j.appender.console.target=System.err
log4j.appender.console.layout=org.apache.log4j.PatternLayout
log4j.appender.console.layout.ConversionPattern=%d{yy/MM/dd HH:mm:ss} %p %c{1}: %m%n
```

## 安全配置

### 认证配置

```properties
# 认证
spark.authenticate           true
spark.authenticate.secret   <secret-key>

# SSL配置
spark.ssl.enabled           true
spark.ssl.keyStore         /path/to/keystore
spark.ssl.keyStorePassword <password>
spark.ssl.trustStore       /path/to/truststore
spark.ssl.trustStorePassword <password>
```

### 权限控制

```properties
# ACL配置
spark.acls.enable          true
spark.admin.acls          admin1,admin2
spark.modify.acls         user1,user2
spark.ui.view.acls       viewer1,viewer2
```

## 资源管理

### 动态分配

```properties
# 动态资源分配
spark.dynamicAllocation.enabled        true
spark.dynamicAllocation.minExecutors   1
spark.dynamicAllocation.maxExecutors   100
spark.dynamicAllocation.initialExecutors 5
spark.dynamicAllocation.schedulerBacklogTimeout 1s
```

### 资源调度

```properties
# 调度配置
spark.scheduler.mode       FAIR
spark.scheduler.allocation.file  /path/to/fairscheduler.xml
spark.scheduler.pool      production
```

## 性能优化

### 执行优化

```properties
# 执行相关
spark.default.parallelism        200
spark.sql.shuffle.partitions     200
spark.broadcast.compress         true
spark.rdd.compress              true
```

### IO优化

```properties
# IO相关
spark.io.compression.codec      lz4
spark.io.compression.snappy.blockSize 32k
spark.shuffle.compress         true
spark.shuffle.spill.compress   true
```

## 运维实践

### 健康检查

```bash
# 检查集群状态
curl http://spark-master:8080/json/

# 检查应用状态
curl http://spark-master:4040/api/v1/applications/

# 检查执行器状态
curl http://spark-master:4040/api/v1/applications/<app-id>/executors
```

### 故障处理

1. **Driver故障**
   - 检查日志
   - 重启应用
   - 恢复状态

2. **Executor故障**
   - 自动重启
   - 资源回收
   - 任务重调度

3. **数据倾斜**
   - 识别热点
   - 优化分区
   - 调整并行度

### 性能调优

1. **内存调优**
   - 监控GC
   - 调整内存比例
   - 优化缓存策略

2. **计算优化**
   - 并行度设置
   - 分区优化
   - 数据本地性

## 最佳实践

1. **部署建议**
   - 合理的资源规划
   - 完善的监控体系
   - 可靠的备份策略

2. **配置管理**
   - 环境隔离
   - 配置版本控制
   - 定期审查

3. **运维管理**
   - 自动化部署
   - 监控告警
   - 定期维护

## 参考资源

- [Spark配置指南](https://spark.apache.org/docs/latest/configuration.html)
- [Spark部署指南](https://spark.apache.org/docs/latest/cluster-overview.html)
- [Spark监控指南](https://spark.apache.org/docs/latest/monitoring.html) 