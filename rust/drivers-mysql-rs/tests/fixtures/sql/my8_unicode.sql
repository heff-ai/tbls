-- MySQL 8: unicode and quoted identifiers, comments with newlines and emoji.
DROP DATABASE IF EXISTS tbls_rs_my8_unicode;
CREATE DATABASE tbls_rs_my8_unicode DEFAULT CHARACTER SET utf8mb4;
USE tbls_rs_my8_unicode;
CREATE TABLE `ユーザー` (
  `ID` INT NOT NULL AUTO_INCREMENT,
  `名前` VARCHAR(20) NOT NULL DEFAULT '名無し' COMMENT '名前 😀\n2行目',
  `e-mail` VARCHAR(100) COMMENT 'tab\there',
  PRIMARY KEY (`ID`),
  UNIQUE KEY `名前_一意` (`名前`)
) COMMENT='ユーザー 🎉\r\nCRLF';
CREATE TABLE `注文` (
  `id` INT NOT NULL PRIMARY KEY,
  `ユーザーID` INT NOT NULL,
  `my col` INT,
  KEY `索引` (`ユーザーID`, `my col`),
  CONSTRAINT `注文_fk` FOREIGN KEY (`ユーザーID`) REFERENCES `ユーザー` (`ID`)
);
CREATE TABLE `my table` (`my col` INT PRIMARY KEY, `col"dq` INT, `col'sq` INT) COMMENT='spaces';
CREATE TABLE `Upper` (id INT PRIMARY KEY);
CREATE TABLE `upper` (id INT PRIMARY KEY, up_id INT, FOREIGN KEY (up_id) REFERENCES `Upper` (id));
CREATE TABLE `hyphen-table` (`hyphen-column` INT PRIMARY KEY);
CREATE TABLE `dot.table` (id INT PRIMARY KEY);
CREATE TABLE `emoji😀` (`😀` INT PRIMARY KEY COMMENT '😀😀');
CREATE VIEW `ビュー` AS SELECT u.`名前`, o.`id` FROM `ユーザー` u JOIN `注文` o ON o.`ユーザーID` = u.`ID`;
CREATE VIEW `view with space` AS SELECT `my col` FROM `my table`;
CREATE VIEW `v_dot` AS SELECT id FROM `dot.table`;
CREATE VIEW `v_db_qualified` AS SELECT id FROM tbls_rs_my8_unicode.`Upper`;
DELIMITER //
CREATE TRIGGER `トリガー` BEFORE INSERT ON `ユーザー` FOR EACH ROW SET NEW.`名前` = CONCAT(NEW.`名前`, '様')//
DELIMITER ;
