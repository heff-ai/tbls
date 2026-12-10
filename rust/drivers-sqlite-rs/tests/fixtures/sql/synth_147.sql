-- synthetic schema
PRAGMA foreign_keys = OFF;
CREATE TABLE `logs` (
  "status" PRIMARY KEY Check /* c */ ("Order" LIKE '%(%'), "Order" VARCHAR(10) NOT NULL, e INT NOT NULL);
CREATE INDEX "logs_idx0" ON [logs] ([Order] ASC, "status") WHERE "Order" IS NOT NULL;
CREATE VIEW [v_logs0] AS SELECT "Order", "e" FROM `logs`;
CREATE VIEW v_logs1 AS SELECT status, [Order], e FROM logs;
CREATE TRIGGER trg_logs AFTER INSERT ON "logs" BEGIN SELECT 1; END;
