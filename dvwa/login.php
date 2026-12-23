<?php

define( 'DVWA_WEB_PAGE_TO_ROOT', '' );
require_once DVWA_WEB_PAGE_TO_ROOT . 'dvwa/includes/dvwaPage.inc.php';

dvwaPageStartup( array( ) );

dvwaDatabaseConnect();

if( isset( $_POST[ 'Login' ] ) ) {
	// Anti-CSRF
	if (array_key_exists ("session_token", $_SESSION)) {
		$session_token = $_SESSION[ 'session_token' ];
	} else {
		$session_token = "";
	}

	$submittedToken = isset( $_REQUEST[ 'user_token' ] ) && is_string( $_REQUEST[ 'user_token' ] ) ? $_REQUEST[ 'user_token' ] : '';
	checkToken( $submittedToken, $session_token, 'login.php' );

	$user    = isset( $_POST[ 'username' ] ) && is_string( $_POST[ 'username' ] ) ? trim( $_POST[ 'username' ] ) : '';
	$rawPass = isset( $_POST[ 'password' ] ) && is_string( $_POST[ 'password' ] ) ? $_POST[ 'password' ] : '';

	// Validate that username and password are not empty.
	if( $user === '' || trim( $rawPass ) === '' ) {
		dvwaMessagePush( 'Username and password cannot be empty. Login failed.' );
		dvwaRedirect( 'login.php' );
		exit;
	}

	$query = ("SELECT table_schema, table_name, create_time
				FROM information_schema.tables
				WHERE table_schema='{$_DVWA['db_database']}' AND table_name='users'
				LIMIT 1");
	$result = @mysqli_query($GLOBALS["___mysqli_ston"],  $query );
	if( !$result || mysqli_num_rows( $result ) != 1 ) {
		dvwaMessagePush( "First time using DVWA.<br />Need to run 'setup.php'." );
		dvwaRedirect( DVWA_WEB_PAGE_TO_ROOT . 'setup.php' );
	}

	// Fixed V-05 (CWE-916): prepared statement lookup + salted bcrypt verification via password_verify().
	$stmt = mysqli_prepare( $GLOBALS["___mysqli_ston"], 'SELECT user, password FROM `users` WHERE user = ? LIMIT 1' );
	if( $stmt ) {
		mysqli_stmt_bind_param( $stmt, 's', $user );
		mysqli_stmt_execute( $stmt );
		$stmtResult = mysqli_stmt_get_result( $stmt );
		$row        = $stmtResult ? mysqli_fetch_assoc( $stmtResult ) : null;
		mysqli_stmt_close( $stmt );

		if( is_array( $row ) && isset( $row['password'] ) && password_verify( $rawPass, $row['password'] ) ) {
			dvwaMessagePush( "You have logged in as '{$row['user']}'" );
			dvwaLogin( $row['user'] );
			dvwaRedirect( DVWA_WEB_PAGE_TO_ROOT . 'index.php' );
		}
	}

	// Login failed
	dvwaMessagePush( 'Login failed' );
	dvwaRedirect( 'login.php' );
}

$messagesHtml = messagesPopAllToHtml();

Header( 'Cache-Control: no-cache, must-revalidate');    // HTTP/1.1
Header( 'Content-Type: text/html;charset=utf-8' );      // TODO- proper XHTML headers...
Header( 'Expires: Tue, 23 Jun 2009 12:00:00 GMT' );     // Date in the past

// Anti-CSRF
generateSessionToken();

echo "<!DOCTYPE html>

<html lang=\"en-GB\">

	<head>

		<meta http-equiv=\"Content-Type\" content=\"text/html; charset=UTF-8\" />

		<title>Login :: Damn Vulnerable Web Application (DVWA)</title>

		<link rel=\"stylesheet\" type=\"text/css\" href=\"" . DVWA_WEB_PAGE_TO_ROOT . "dvwa/css/login.css\" />

	</head>

	<body>

	<div id=\"wrapper\">

	<div id=\"header\">

	<br />

	<p><img src=\"" . DVWA_WEB_PAGE_TO_ROOT . "dvwa/images/login_logo.png\" /></p>

	<br />

	</div> <!--<div id=\"header\">-->

	<div id=\"content\">

	<form action=\"login.php\" method=\"post\">

	<fieldset>

			<label for=\"user\">Username</label> <input type=\"text\" class=\"loginInput\" size=\"20\" name=\"username\"><br />


			<label for=\"pass\">Password</label> <input type=\"password\" class=\"loginInput\" AUTOCOMPLETE=\"off\" size=\"20\" name=\"password\"><br />

			<br />

			<p class=\"submit\"><input type=\"submit\" value=\"Login\" name=\"Login\"></p>

	</fieldset>

	" . tokenField() . "

	</form>

	<br />

	{$messagesHtml}

	<br />
	<br />
	<br />
	<br />
	<br />
	<br />
	<br />
	<br />

	</div > <!--<div id=\"content\">-->

	<div id=\"footer\">

	<p>" . dvwaExternalLinkUrlGet( 'https://github.com/digininja/DVWA/', 'Damn Vulnerable Web Application (DVWA)' ) . "</p>

	</div> <!--<div id=\"footer\"> -->

	</div> <!--<div id=\"wrapper\"> -->

	</body>

</html>";

?>
