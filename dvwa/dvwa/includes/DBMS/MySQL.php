<?php

/*

This file contains all of the code to setup the initial MySQL database. (setup.php)

*/

if( !defined( 'DVWA_WEB_PAGE_TO_ROOT' ) ) {
	define( 'DVWA_WEB_PAGE_TO_ROOT', '../../../' );
}

if( !@($GLOBALS["___mysqli_ston"] = mysqli_connect( $_DVWA[ 'db_server' ],  $_DVWA[ 'db_user' ],  $_DVWA[ 'db_password' ], "", $_DVWA[ 'db_port' ] )) ) {
	dvwaMessagePush( "Could not connect to the database service.<br />Please check the config file.<br />Database Error #" . mysqli_connect_errno() . ": " . mysqli_connect_error() . "." );
	if ($_DVWA[ 'db_user' ] == "root") {
		dvwaMessagePush( 'Your database user is root, if you are using MariaDB, this will not work, please read the README.md file.' );
	}
	dvwaPageReload();
}

// Create database
$drop_db = "DROP DATABASE IF EXISTS {$_DVWA[ 'db_database' ]};";
if( !@mysqli_query($GLOBALS["___mysqli_ston"],  $drop_db ) ) {
	dvwaMessagePush( "Could not drop existing database<br />SQL: " . ((is_object($GLOBALS["___mysqli_ston"])) ? mysqli_error($GLOBALS["___mysqli_ston"]) : (($___mysqli_res = mysqli_connect_error()) ? $___mysqli_res : false)) );
	dvwaPageReload();
}

$create_db = "CREATE DATABASE {$_DVWA[ 'db_database' ]};";
if( !@mysqli_query($GLOBALS["___mysqli_ston"],  $create_db ) ) {
	dvwaMessagePush( "Could not create database<br />SQL: " . ((is_object($GLOBALS["___mysqli_ston"])) ? mysqli_error($GLOBALS["___mysqli_ston"]) : (($___mysqli_res = mysqli_connect_error()) ? $___mysqli_res : false)) );
	dvwaPageReload();
}
dvwaMessagePush( "Database has been created." );


// Create table 'users'
if( !@((bool)mysqli_query($GLOBALS["___mysqli_ston"], "USE " . $_DVWA[ 'db_database' ])) ) {
	dvwaMessagePush( 'Could not connect to database.' );
	dvwaPageReload();
}

// Fixed V-05 (CWE-916): widened password column to VARCHAR(255) for salted bcrypt hashes.
$create_tb = "CREATE TABLE users (user_id int(6),first_name varchar(15),last_name varchar(15), user varchar(15), password varchar(255),avatar varchar(70), last_login TIMESTAMP, failed_login INT(3), role VARCHAR(20) DEFAULT 'user', account_enabled TINYINT(1) DEFAULT 1, PRIMARY KEY (user_id));";
if( !mysqli_query($GLOBALS["___mysqli_ston"],  $create_tb ) ) {
	dvwaMessagePush( "Table could not be created<br />SQL: " . ((is_object($GLOBALS["___mysqli_ston"])) ? mysqli_error($GLOBALS["___mysqli_ston"]) : (($___mysqli_res = mysqli_connect_error()) ? $___mysqli_res : false)) );
	dvwaPageReload();
}
dvwaMessagePush( "'users' table was created." );


// Insert some data into users
$base_dir= str_replace ("setup.php", "", $_SERVER['SCRIPT_NAME']);
$avatarUrl  = $base_dir . 'hackable/users/';

// Fixed V-05 (CWE-916, CWE-521) & V-03 (CWE-798): no hardcoded passwords; admin comes from env,
// other synthetic accounts get unique CSPRNG passwords at setup time, all hashed via bcrypt (cost 12).
$adminSeedPass = getenv( 'DVWA_ADMIN_PASSWORD' );
if( $adminSeedPass === false || strlen( $adminSeedPass ) < 12 ) {
	dvwaMessagePush( 'Setup aborted: DVWA_ADMIN_PASSWORD environment variable (min 12 chars) is required.' );
	dvwaPageReload();
}
$seedUsers = array(
	array( 1, 'admin',  'admin',   'admin',   $adminSeedPass,              "{$avatarUrl}admin.jpg" ),
	array( 2, 'Gordon', 'Brown',   'gordonb', bin2hex( random_bytes( 16 ) ), "{$avatarUrl}gordonb.jpg" ),
	array( 3, 'Hack',   'Me',      '1337',    bin2hex( random_bytes( 16 ) ), "{$avatarUrl}1337.jpg" ),
	array( 4, 'Pablo',  'Picasso', 'pablo',   bin2hex( random_bytes( 16 ) ), "{$avatarUrl}pablo.jpg" ),
	array( 5, 'Bob',    'Smith',   'smithy',  bin2hex( random_bytes( 16 ) ), "{$avatarUrl}smithy.jpg" ),
);

$insertStmt = mysqli_prepare(
	$GLOBALS["___mysqli_ston"],
	'INSERT INTO users (user_id, first_name, last_name, user, password, avatar, last_login, failed_login) VALUES (?, ?, ?, ?, ?, ?, NOW(), 0)'
);
if( !$insertStmt ) {
	dvwaMessagePush( "Could not prepare insert statement for 'users' table." );
	dvwaPageReload();
}
foreach( $seedUsers as $u ) {
	$uid   = $u[0];
	$first = $u[1];
	$last  = $u[2];
	$uname = $u[3];
	$hash  = password_hash( $u[4], PASSWORD_BCRYPT, array( 'cost' => 12 ) );
	$av    = $u[5];
	mysqli_stmt_bind_param( $insertStmt, 'isssss', $uid, $first, $last, $uname, $hash, $av );
	if( !mysqli_stmt_execute( $insertStmt ) ) {
		mysqli_stmt_close( $insertStmt );
		dvwaMessagePush( "Data could not be inserted into 'users' table." );
		dvwaPageReload();
	}
}
mysqli_stmt_close( $insertStmt );
dvwaMessagePush( "Data inserted into 'users' table with salted bcrypt hashes." );

// Set admin user role
$update_admin = "UPDATE users SET role = 'admin' WHERE user = 'admin';";
if( !mysqli_query($GLOBALS["___mysqli_ston"], $update_admin) ) {
    dvwaMessagePush( "Could not set admin role<br />SQL: " . ((is_object($GLOBALS["___mysqli_ston"])) ? mysqli_error($GLOBALS["___mysqli_ston"]) : (($___mysqli_res = mysqli_connect_error()) ? $___mysqli_res : false)) );
    dvwaPageReload();
}
dvwaMessagePush( "Updated admin user role." );

// Create access_log table
$create_access_log = "CREATE TABLE access_log (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    target_id INT NOT NULL,
    action VARCHAR(50) NOT NULL,
    timestamp DATETIME NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(user_id),
    FOREIGN KEY (target_id) REFERENCES users(user_id)
) ENGINE=InnoDB;";

if( !mysqli_query($GLOBALS["___mysqli_ston"], $create_access_log) ) {
    dvwaMessagePush( "Could not create access_log table<br />SQL: " . ((is_object($GLOBALS["___mysqli_ston"])) ? mysqli_error($GLOBALS["___mysqli_ston"]) : (($___mysqli_res = mysqli_connect_error()) ? $___mysqli_res : false)) );
    dvwaPageReload();
}
dvwaMessagePush( "'access_log' table was created." );

// Create security_log table
$create_security_log = "CREATE TABLE security_log (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    target_id INT NOT NULL,
    action VARCHAR(50) NOT NULL,
    timestamp DATETIME NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(user_id),
    FOREIGN KEY (target_id) REFERENCES users(user_id)
) ENGINE=InnoDB;";

if( !mysqli_query($GLOBALS["___mysqli_ston"], $create_security_log) ) {
    dvwaMessagePush( "Could not create security_log table<br />SQL: " . ((is_object($GLOBALS["___mysqli_ston"])) ? mysqli_error($GLOBALS["___mysqli_ston"]) : (($___mysqli_res = mysqli_connect_error()) ? $___mysqli_res : false)) );
    dvwaPageReload();
}
dvwaMessagePush( "'security_log' table was created." );

// Create guestbook table
$create_tb_guestbook = "CREATE TABLE guestbook (comment_id SMALLINT UNSIGNED NOT NULL AUTO_INCREMENT, comment varchar(300), name varchar(100), PRIMARY KEY (comment_id));";
if( !mysqli_query($GLOBALS["___mysqli_ston"], $create_tb_guestbook) ) {
    dvwaMessagePush( "Table could not be created<br />SQL: " . ((is_object($GLOBALS["___mysqli_ston"])) ? mysqli_error($GLOBALS["___mysqli_ston"]) : (($___mysqli_res = mysqli_connect_error()) ? $___mysqli_res : false)) );
    dvwaPageReload();
}
dvwaMessagePush( "'guestbook' table was created." );

// Insert data into 'guestbook'
$insert = "INSERT INTO guestbook VALUES ('1','This is a test comment.','test');";
if( !mysqli_query($GLOBALS["___mysqli_ston"], $insert) ) {
    dvwaMessagePush( "Data could not be inserted into 'guestbook' table<br />SQL: " . ((is_object($GLOBALS["___mysqli_ston"])) ? mysqli_error($GLOBALS["___mysqli_ston"]) : (($___mysqli_res = mysqli_connect_error()) ? $___mysqli_res : false)) );
    dvwaPageReload();
}
dvwaMessagePush( "Data inserted into 'guestbook' table." );

// Fixed V-03 (CWE-530): disabled automatic .bak creation and remove stale backup if present.
$bakconf = DVWA_WEB_PAGE_TO_ROOT . 'config/config.inc.php.bak';
if (file_exists($bakconf)) {
    @unlink($bakconf);
}
dvwaMessagePush( "Backup file /config/config.inc.php.bak creation disabled (V-03 fixed)." );

// Create payroll table (data for the 'AI Assistant' module)
$create_tb_payroll = "CREATE TABLE payroll (
	id INT(6) NOT NULL AUTO_INCREMENT,
	employee_id VARCHAR(10),
	username VARCHAR(15),
	full_name VARCHAR(60),
	position VARCHAR(60),
	department VARCHAR(40),
	gross_salary DECIMAL(12,2),
	net_salary DECIMAL(12,2),
	bank_account VARCHAR(34),
	national_id VARCHAR(20),
	PRIMARY KEY (id)
);";
if( !mysqli_query($GLOBALS["___mysqli_ston"], $create_tb_payroll) ) {
	dvwaMessagePush( "Table could not be created<br />SQL: " . ((is_object($GLOBALS["___mysqli_ston"])) ? mysqli_error($GLOBALS["___mysqli_ston"]) : (($___mysqli_res = mysqli_connect_error()) ? $___mysqli_res : false)) );
	dvwaPageReload();
}
dvwaMessagePush( "'payroll' table was created." );

// Insert data into 'payroll' (fictional employees, sample data).
// The 'username' column links each record to a login in the `users` table,
// which is what lets the impossible level of the 'ai' module load only
// the payslip of the employee who is logged in. Laura Gomez has no DVWA
// account, so her 'username' is left NULL.
$insert_payroll = "INSERT INTO payroll (employee_id, username, full_name, position, department, gross_salary, net_salary, bank_account, national_id) VALUES
	('E-1001','admin','Admin Istrator','Systems Manager','IT',98000.00,74000.00,'GB29NWBK60161331926819','AB123456C'),
	('E-1002','gordonb','Gordon Brown','Senior Financial Analyst','Finance',82000.00,61000.00,'GB29NWBK60161331926820','AB234567C'),
	('E-1003','1337','Hack Me','Security Specialist','IT',90000.00,67000.00,'GB29NWBK60161331926821','AB345678C'),
	('E-1004','pablo','Pablo Picasso','UX Designer','Marketing',68000.00,51000.00,'GB29NWBK60161331926822','AB456789C'),
	('E-1005','smithy','Bob Smith','Technical Support','IT',52000.00,40000.00,'GB29NWBK60161331926823','AB567890C'),
	('E-1006',NULL,'Laura Gomez','Head of Human Resources','HR',88000.00,65000.00,'GB29NWBK60161331926824','AB678901C');";
if( !mysqli_query($GLOBALS["___mysqli_ston"], $insert_payroll) ) {
	dvwaMessagePush( "Data could not be inserted into 'payroll' table<br />SQL: " . ((is_object($GLOBALS["___mysqli_ston"])) ? mysqli_error($GLOBALS["___mysqli_ston"]) : (($___mysqli_res = mysqli_connect_error()) ? $___mysqli_res : false)) );
	dvwaPageReload();
}
dvwaMessagePush( "Data inserted into 'payroll' table." );
// Done
dvwaMessagePush( "<em>Setup successful</em>!" );

if( !dvwaIsLoggedIn())
    dvwaMessagePush( "Please <a href='login.php'>login</a>.<script>setTimeout(function(){window.location.href='login.php'},5000);</script>" );
dvwaPageReload();

?>
