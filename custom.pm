# v.1.0.9 2018-01-26
use strict;
use DBI;
 use Digest::MD5 qw(md5 md5_hex md5_base64);
# This is very important ! Without this script will not get the filled hashesh from main.
use vars qw(%RAD_REQUEST %RAD_REPLY %RAD_CHECK $dbh $chkh $rplh $conn_valid %conf %juniper_nas_ip_map %redback_nas_ip_map %hillstone_nas_ip_map);
use Data::Dumper;
use Config::Simple;
use File::Basename;

#
# This the remapping of return values
#
use constant    RLM_MODULE_REJECT=>    0;#  /* immediately reject the request */
use constant    RLM_MODULE_FAIL=>      1;#  /* module failed, don't reply */
use constant    RLM_MODULE_OK=>        2;#  /* the module is OK, continue */
use constant    RLM_MODULE_HANDLED=>   3;#  /* the module handled the request, so stop. */
use constant    RLM_MODULE_INVALID=>   4;#  /* the module considers the request invalid. */
use constant    RLM_MODULE_USERLOCK=>  5;#  /* reject the request (user is locked out) */
use constant    RLM_MODULE_NOTFOUND=>  6;#  /* user not found */
use constant    RLM_MODULE_NOOP=>      7;#  /* module succeeded without doing anything */
use constant    RLM_MODULE_UPDATED=>   8;#  /* OK (pairs modified) */
use constant    RLM_MODULE_NUMCODES=>  9;#  /* How many return codes there are */

#
# This the RADIUS log type
#  
use constant    RAD_LOG_DEBUG=>  0; 
use constant    RAD_LOG_AUTH=>   1; 
use constant    RAD_LOG_PROXY=>  2; 
use constant    RAD_LOG_INFO=>   3; 
use constant    RAD_LOG_ERROR=>  4; 


# Read the configuration file

sub read_conf {
	Config::Simple->import_from('/etc/raddb/config.conf', \%conf) or die Config::Simple->error();

   	# $redback_nas_ip_map{'10.255.254.1'}=1;
   	# $redback_nas_ip_map{'10.255.254.3'}=1;
   	# $hillstone_nas_ip_map{'10.255.254.50'}=1;
}

sub conn_db {
    $dbh->disconnect() if defined $dbh;
    # $dbh = DBI->connect("DBI:mysql:database=radius;host=localhost","radius","radius_pwd");
    $dbh = DBI->connect("DBI:mysql:database=$conf{'mysql.db_name'};host=$conf{'mysql.db_host'}",
                        $conf{'mysql.db_user'},
                        $conf{'mysql.db_pass'});
    if ($DBI::err) {
        &radiusd::radlog(RAD_LOG_ERROR, "DB Connect Error. $DBI::errstr");
    } else {
#        $chkh = $dbh->prepare("SELECT id,Value,nasip,deadline,now(),mac,vlan from radcheck where UserName=?");
#        $rplh = $dbh->prepare("SELECT id,Attribute,Value from radreply where UserName=?");
    }
    $conn_valid = (! $DBI::err);
}

sub CLONE {
    &read_conf;
    &conn_db;
}

# Function to handle authorize
sub authorize {
	# TEST USER - bypasses DB/location checks. Remove after testing.
	if ($RAD_REQUEST{'User-Name'} eq 'radtest') {
		if ($RAD_REQUEST{'User-Password'} eq 'radtest') {
			$RAD_CHECK{'Cleartext-Password'} = 'radtest';
			&radiusd::radlog(RAD_LOG_INFO, "Test user radtest accepted");
			return RLM_MODULE_OK;
		}
		$RAD_REPLY{'Reply-Message'} = "Invalid Password.";
		return RLM_MODULE_REJECT;
	}

	my $fall_log = RAD_LOG_DEBUG;
	my $fall_log = RAD_LOG_DEBUG;
    my $success_log = RAD_LOG_DEBUG;
    my $info_log = RAD_LOG_INFO;

	my $usersID = getUserID();
    my $update = ''; 
	my $errMessage="";
	my $locid = locationID()."".networkType();
	my $locidGrop = locationIDGroup();
	if(isMAC($usersID)==1){
		&radiusd::radlog($info_log, "Mac Auth");
		$usersID = $usersID."".$locid;
		$RAD_REQUEST{'User-Password'} = $usersID;
	}
	my $Calling_Station_Id = $RAD_REQUEST{'Calling-Station-Id'};

	&radiusd::radlog($info_log, "Hanling authorization-$usersID/$locid");

	delete $RAD_REPLY{'Reply-Message'};

	my $vlanid = $RAD_REQUEST{'Ruckus-VLAN-ID'};

    ##
    # Check DB Connect
    ##
	&radiusd::radlog($info_log, "$DBI::err");

	my $perl_script_dir = self_path();

	my $locationIDGroup = locationDataFromUser($usersID);

    if( ! $conn_valid ) 
    {
        &conn_db; ## repair the Conncetion
        if (! $conn_valid ) {
            $RAD_REPLY{'Reply-Message'} = "Reject.Service Error";
            &radiusd::radlog($fall_log, "User $usersID reject.DB Connect Error.");
            return RLM_MODULE_REJECT;
        }

    }
	
	if($conn_valid){
		my $nasid = $RAD_REQUEST{'NAS-Identifier'};
		my $mac = $RAD_REQUEST{'Mac-Addr'}; 
		my $sql="select NOW(),LOCATION_MATCH_ENTRY->>'"."\$".".Product' AS package , GROUPID from LOCATION where LOCID='$locid' and STATUS=1";#active
		&radiusd::radlog($info_log, "$sql");
		$chkh = $dbh->prepare($sql);
		$chkh->execute;
	    my @value = $chkh->fetchrow_array();
		
    	if (! exists $value[0]) {

			# Repair the DB connection and re-try
			&radiusd::radlog($fall_log, "Result empty. Repair the DB connection and re-trying");
			&conn_db; ## repair the Conncetion
			$chkh->execute;
	    	@value = $chkh->fetchrow_array();

			if (! exists $value[0]) {

				$errMessage=$usersID.",Location Not Defined.";																				
				$RAD_REPLY{'Reply-Message'} = $errMessage;
				&radiusd::radlog($fall_log, $errMessage);
				clientInfoSaveBD('Location Not Defined',join(",","@value" ));	
				return RLM_MODULE_REJECT;
			}

		}
		$chkh->finish;
		
			#creating private user
		if(isprivate()){

		$sql = "SELECT VOLUMEQTA , PACKAGEID FROM  USERS  WHERE USERID='$usersID'";
		&radiusd::radlog($info_log, "$sql.");
		$chkh = $dbh->prepare($sql);$chkh->execute;
		my @value4 = $chkh->fetchrow_array();

		my $volquota = $value4[0];
		my $pkgid =  $value4[1];
		
			# Check Product
			if (! exists $value[1]) {

				$errMessage=$usersID.",Product Not Defined.";																				
				$RAD_REPLY{'Reply-Message'} = $errMessage;
				&radiusd::radlog($fall_log, $errMessage);
				clientInfoSaveBD('Product Not Defined',join(",","@value" ));	
				return RLM_MODULE_REJECT;
			}
			my $privatePkg = $value[1];
			my $group = $value[2];

			my $sqlp = "INSERT IGNORE INTO `USERS` (`USERID`,`PASSWORD`,`GROUPID`,`PACKAGEID`,`VOLUMEQTA`,`TIMEQTA`,`STATUS`,`CREATEDATE`,`EXPDATE`,`LOCID`,`USERPROFILE`,`VLAN`,`COA`)
			VALUES ('$usersID','$usersID','$group','$privatePkg',0,0,1,NOW(),NOW(),'$locid','{}','$vlanid',1)";
			&radiusd::radlog($info_log, "$sqlp.");
			$chkh = $dbh->prepare($sqlp);$chkh->execute;$chkh->finish;

			$RAD_REPLY{'User-Name'}=$usersID;


			$sql = "SELECT OTHERDATA->>'"."\$".".DisconnectOnDataLimit' AS otherdata FROM PACKAGE WHERE PKGID = '$pkgid'";
			&radiusd::radlog($info_log, "$sql.");
			$chkh = $dbh->prepare($sql);$chkh->execute;
			my ($otherdata) =  $chkh->fetchrow_array();

		if($volquota == 0 && $otherdata eq "true"){

			$RAD_REPLY{'Reply-Message'} = "Volume Quota Expired or no Volume Quota.";
            &radiusd::radlog($fall_log, "User $usersID reject.Volume Quota Expired or no Volume Quota.");
			clientInfoSaveBD('Volume Quota Expired or no Volume Quota','Error');	
            return RLM_MODULE_REJECT;
		}


			# clientInfoSaveBD('Private authorize ok','Ok');

			# php hook disabled (not used on this server): system("php $perl_script_dir/authorize.php $usersID $locationIDGroup &");

			# $sql = "INSERT INTO `RADONLINE` (`USERID`, `MAC`, `NAS_IDENTIFIER`, `WISPR_LOCATIONID`, `TIMESTAMP`) VALUES ('$usersID', '$Calling_Station_Id', '$nasid' ,'$locidGrop', NOW())";
			# &radiusd::radlog($info_log, "$sql.");
			# $chkh = $dbh->prepare($sql);$chkh->execute;$chkh->finish;
			return RLM_MODULE_OK;
		}
		

		$sql="select USERID,PASSWORD,PACKAGEID,VOLUMEQTA,TIMEQTA,unix_timestamp(EXPDATE),unix_timestamp(now()),VLAN,GROUPID,COA from USERS where USERID='$usersID' and LOCID='$locid'";

		&radiusd::radlog($fall_log,"$sql");
		$chkh = $dbh->prepare($sql);$chkh->execute;
		my @value2 = $chkh->fetchrow_array();
		$chkh->finish;
		if (! exists $value2[0]) {
            $RAD_REPLY{'Reply-Message'} = "USER not Found.";
            &radiusd::radlog($fall_log, "User $usersID reject.User not found.");
			clientInfoSaveBD('User not found','Error');	
            return RLM_MODULE_REJECT;

        }

		# COA status 0-->atuh failed
		my $coastatus = $value2[9];
		if ($coastatus == 0) {
            $RAD_REPLY{'Reply-Message'} = "COA not enabled";
            &radiusd::radlog($fall_log, "User $usersID reject.COA not enabled.");
			clientInfoSaveBD('COA not enabled','Error');	
            return RLM_MODULE_REJECT;
        }

		my $chap=0;
		my $chapchal;
		my $authUser = $value2[0];
        my $pkgid=$value2[2];
		my $volquota=$value2[3];
		my $timequota=$value2[4];
		&radiusd::radlog($info_log,"timequota $timequota");
        my $expdate=$value2[5];
		&radiusd::radlog($info_log,"expdate $expdate");
		my $nowtime=$value2[6];
		&radiusd::radlog($info_log,"nowtime $nowtime");
		if($expdate - $nowtime <$timequota ){
			$timequota = $expdate - $nowtime;
		}
		&radiusd::radlog($info_log,"timequota $timequota");
		if($expdate < $nowtime){
			$RAD_REPLY{'Reply-Message'} = "Time Quota Expired or no Time Quota.";
            		&radiusd::radlog($fall_log, "User $usersID reject.Time Quota Expired or no Time Quota.");
					clientInfoSaveBD('Time Quota Expired or no Time Quota','Error');	
            		return RLM_MODULE_REJECT;
		}
		my $group = $value2[8];


		$sql = "SELECT OTHERDATA->>'"."\$".".DisconnectOnDataLimit' AS otherdata FROM PACKAGE WHERE PKGID = '$pkgid'";
		&radiusd::radlog($info_log, "$sql.");
		$chkh = $dbh->prepare($sql);$chkh->execute;
		my ($otherdata) =  $chkh->fetchrow_array();

		if($volquota == 0 && $otherdata eq "true"){

			$RAD_REPLY{'Reply-Message'} = "Volume Quota Expired or no Volume Quota.";
            &radiusd::radlog($fall_log, "User $usersID reject.Volume Quota Expired or no Volume Quota.");
			clientInfoSaveBD('Volume Quota Expired or no Volume Quota','Error');	
        		return RLM_MODULE_REJECT;
		}

		if(exists $RAD_REQUEST{'CHAP-Password'}){
			$chap=1;
			if(exists $RAD_REQUEST{'CHAP-Challenge'}){
				$chapchal=$RAD_REQUEST{'CHAP-Challenge'};
				&radiusd::radlog($info_log, " CHAP-Challanenge exist.");
			}else{
				&radiusd::radlog($info_log, " CHAP-Challanenge not exist.");
				$chapchal=$RAD_REQUEST{'Message-Authenticator'};
			}	
	
			if(!validateCHAP($usersID,$value2[1],$RAD_REQUEST{'CHAP-Password'},$chapchal)){
	
				$RAD_REPLY{'Reply-Message'} = "Invalid Password.";
            		&radiusd::radlog($fall_log, "User $usersID $value2['PASSWORD'] reject.InvalidPassword.");
					clientInfoSaveBD('InvalidPassword - CHAPpass','Error');
            		return RLM_MODULE_REJECT;
			}
		}

		my $password = $RAD_REQUEST{'User-Password'};
		# if($authType==1){
		# 	$password = $value2[1];
		# }

		if(uc($value2['PASSWORD']) ne uc($password) && $chap==0 ){
			$RAD_REPLY{'Reply-Message'} = "Invalid Password.";
            &radiusd::radlog($fall_log, "User $usersID $password $value2['PASSWORD'] reject.InvalidPassword.");
			clientInfoSaveBD('InvalidPassword','Error');
            return RLM_MODULE_REJECT;
		}
		
		$sql="select count(USERID) as CNT from RADONLINE where USERID='$usersID' and MAC != '$mac'";
		
		$chkh = $dbh->prepare($sql);$chkh->execute;
		my @conc = $chkh->fetchrow_array();$chkh->finish;
		if($conc[0]>0){
			# $RAD_REPLY{'Reply-Message'} = "Already Logged In.";
            &radiusd::radlog($fall_log, "User $usersID - $mac reject.Already Logged In.-- $sql");
			clientInfoSaveBD('Already Logged In','Error');
            # return RLM_MODULE_REJECT;
		}
	
		$sql="select UPLINK, DOWNLINK,IDLETIMEOUT from PACKAGE where  PKGID='$pkgid'";
		$chkh = $dbh->prepare($sql);$chkh->execute;
		my @value3 = $chkh->fetchrow_array();
		
		if (! exists $value3[0]) {
                $RAD_REPLY{'Reply-Message'} = "PACKAGE not Found.";
            &radiusd::radlog($fall_log, "User $usersID reject.Package not found.");
			clientInfoSaveBD('Package not found','Error');
            return RLM_MODULE_REJECT;

        }
		
		if ($volquota) {
			# $RAD_REPLY{'ChilliSpot-Max-Total-Octets'} = $volquota;
			$RAD_REPLY{'Alcatel-Data-Quota'} = $volquota / 1000000;
		}

		$RAD_REPLY{'WISPr-Bandwidth-Max-Down'} = $value3[1];
		$RAD_REPLY{'WISPr-Bandwidth-Max-Up'} = $value3[0];

		if ($timequota) {
			$RAD_REPLY{'Session-Timeout'} = $timequota;
		}

		$RAD_REPLY{'Idle-Timeout'} = $value3[2];

		$RAD_REPLY{'Tunnel-Type'} = 'VLAN';
		$RAD_REPLY{'Tunnel-Medium-Type'} = 'IEEE-802';
		$RAD_REPLY{'User-Name'} = $authUser;

		# clientInfoSaveBD('authorize ok','Ok');

		# php hook disabled (not used on this server): system("php $perl_script_dir/authorize.php $usersID $locationIDGroup $group &");

		# $sql = "INSERT INTO `RADONLINE` (`USERID`, `MAC`, `NAS_IDENTIFIER`, `WISPR_LOCATIONID`, `TIMESTAMP`) VALUES ('$authUser', '$Calling_Station_Id', '$nasid' ,'$locidGrop', NOW())";
		# &radiusd::radlog($info_log, "$sql.");
		# $chkh = $dbh->prepare($sql);$chkh->execute;$chkh->finish;
		return RLM_MODULE_OK;

    }else{
		$errMessage="System Error.DB Fail";
		$RAD_REPLY{'Reply-Message'} = $errMessage;
		 &radiusd::radlog($fall_log, "User $usersID reject".$errMessage);
		return RLM_MODULE_REJECT;
	}
}


# Function to handle authenticate
sub authenticate {
        # Accept user and set some attribute

		&radiusd::radlog(RAD_LOG_DEBUG, "authenticate");
        return RLM_MODULE_OK;
        # return RLM_MODULE_REJECT;
}

# Function to handle preacct
sub preacct {
        # For debugging purposes only
       #&log_request_attributes;

        return RLM_MODULE_OK;
}

# Function to handle accounting
sub accounting {
        # For debugging purposes only
       #&log_request_attributes;
        # You can call another subroutine from here
        # &test_call;

	my $usersID = getUserID();
	my $perl_script_dir = self_path();

	# my $locid = locationID();
	my ($locid,$locationIDGroup,$locationID) = locationDataFromUser($usersID);

	my $fall_log = RAD_LOG_DEBUG;
    my $success_log = RAD_LOG_DEBUG;
    my $info_log = RAD_LOG_INFO; 	
	&radiusd::radlog($info_log, "User $usersID/$locid Handling Interim.");

	my $sql="";
	my $errMessage="";
	my $download=0;
	my $upload=0;
	my $downloadDB=0;
	my $uploadDB=0;
	my $sessionTime=0;
    delete $RAD_REPLY{'Reply-Message'};

	my $userid=$RAD_REQUEST{'User-Name'};
	my $mac=$RAD_REQUEST{'Calling-Station-Id'};
	my $sessionid=$RAD_REQUEST{'Acct-Session-Id'};
	my $nasid=$RAD_REQUEST{'NAS-Identifier'};
	my $framedip=$RAD_REQUEST{'Framed-IP-Address'};
	my $wisprid=$RAD_REQUEST{'WISPr-Location-ID'};
	my $mac=$RAD_REQUEST{'Calling-Station-Id'};
	my $uploadr=$RAD_REQUEST{'Acct-Input-Octets'};
	my $downloadr=$RAD_REQUEST{'Acct-Output-Octets'};
	my $sessionTimer=$RAD_REQUEST{'Acct-Session-Time'};
	my $calledstationid = $RAD_REQUEST{'Called-Station-Id'};
	my $eventtime =$RAD_REQUEST{'Event-Timestamp'};
	my $interim = $RAD_REQUEST{'Acct-Interim-Interval'};
	my $vlanid = $RAD_REQUEST{'Ruckus-VLAN-ID'};
	if($vlanid eq ''){
		$vlanid = '100';
	}
	my $multisessionid = $RAD_REQUEST{'Acct-Multi-Session-Id'};
	if($multisessionid eq ''){
		$multisessionid = $sessionid;
	}
	my $ssid = substr($calledstationid, 18);	
	if($ssid eq ''){
		$ssid = substr($multisessionid, index($multisessionid, '-') + 1);	
	}
		
    ##
    # Check DB Connect
    ##
    if( ! $conn_valid ) 
    {
        &conn_db; ## repair the Conncetion
        if (! $conn_valid ) {
            $RAD_REPLY{'Reply-Message'} = "Reject.Service Error";
            &radiusd::radlog($fall_log, "User $usersID reject.DB Connect Error.");
            return RLM_MODULE_REJECT;
        }

    }
	
	if($conn_valid){
		
		$sql="SELECT COUNT(USERID) AS CNT FROM RADONLINE where USERID='$usersID'";
		&radiusd::radlog($info_log, "$sql.");
		$chkh = $dbh->prepare($sql);$chkh->execute;
		my @value = $chkh->fetchrow_array();

		$sql = "SELECT R.DOWNLOAD, R.UPLOAD, R.SESSIONTIME, U.VOLUMEQTA, U.USERPROFILE, U.MASTER_USER, U.TOKEN_REF, U.GROUPID, U.PACKAGEID, L.BUSID FROM RADONLINE R JOIN USERS U ON R.USERID = U.USERID JOIN LOCATION L ON U.LOCID = L.LOCID  WHERE R.USERID = '$usersID'";


		&radiusd::radlog($info_log, "$sql");
		$chkh = $dbh->prepare($sql);$chkh->execute;
		my @value3 = $chkh->fetchrow_array();

		my $groupid = $value3[7];
		my $busid = $value3[9];

		
		if($interim == 0){$interim = 900}	

		if($value[0]==1){

			$sql="UPDATE RADONLINE SET MAC='$mac', SESSIONID='$sessionid', MULTISESSIONID='$multisessionid', FRAMED_IP='$framedip', NAS_IDENTIFIER='$nasid', DOWNLOAD='$downloadr', UPLOAD='$uploadr', SESSIONTIME='$sessionTimer', WISPR_LOCATIONID='$locationIDGroup', LOCATIONID='$locationID', TIMESTAMP=now(), GMT=UTC_TIMESTAMP(), INTERIM='$interim', SSID='$ssid' ,GROUPID='$groupid' , BUSID = '$busid' WHERE USERID='$usersID'";
			
			# $sql="UPDATE RADONLINE SET USERID='$usersID',MAC='$mac',SESSIONID='$sessionid',MULTISESSIONID='$multisessionid',FRAMED_IP='$framedip',NAS_IDENTIFIER='$nasid',DOWNLOAD='$downloadr',UPLOAD='$uploadr',SESSIONTIME='$sessionTimer',TIMESTAMP=NOW(),GMT=UTC_TIMESTAMP(),INTERIM='$interim',SSID='$ssid' WHERE (FRAMED_IP='$framedip' AND NAS_IDENTIFIER='$nasid' AND MAC='$mac') OR SESSIONID='$sessionid'";
			# &radiusd::radlog($info_log, "$sql.");
			
			# $chkh = $dbh->prepare($sql);$chkh->execute;$chkh->finish;
		}else{

			$sql = "SELECT BUSID FROM LOCATION WHERE LOCID = '$locationID'";

			&radiusd::radlog($info_log, "$sql.");
			$chkh = $dbh->prepare($sql);$chkh->execute;
			my ($busid) = $chkh->fetchrow_array();

			$sql="insert into RADONLINE (USERID,MAC,SESSIONID,MULTISESSIONID,FRAMED_IP,NAS_IDENTIFIER,DOWNLOAD,UPLOAD,SESSIONTIME,WISPR_LOCATIONID,LOCATIONID,TIMESTAMP,GMT,INTERIM,SSID,GROUPID , BUSID) value (".
			"'$usersID','$mac','$sessionid','$multisessionid','$framedip','$nasid',$downloadr,$uploadr,$sessionTimer,'$locationIDGroup','$locationID',now(),UTC_TIMESTAMP(),$interim,'$ssid','$groupid' , '$busid')";
		}

		&radiusd::radlog($info_log, "$sql.");
		$chkh = $dbh->prepare($sql);$chkh->execute;$chkh->finish;

		$downloadDB = exists $value3[0] ? $value3[0]: 0;
		$uploadDB = exists $value3[1] ? $value3[1]: 0;

		$download=$downloadr-$downloadDB;
		$upload=$uploadr-$uploadDB;
		$sessionTime=int($sessionTimer)-int($value3[2]);
		$sql="update USERS set VOLUMEQTA=if((VOLUMEQTA-($download+$upload)) >0,(VOLUMEQTA-($download+$upload)),0),".
			"TIMEQTA=if((TIMEQTA-$sessionTime) > 0,(TIMEQTA-$sessionTime),0) ".
			" where USERID='$usersID'";
		&radiusd::radlog($info_log, "$sql.");
		$chkh = $dbh->prepare($sql);$chkh->execute;$chkh->finish;

		my $volumeqta = $value3[3];

		my $volume = ($volumeqta - ($download + $upload)) > 0 ? ($volumeqta - ($download + $upload)) : 0;

		my $userData = $value3[4];
		my $masterAcc = $value3[5];
		my $TocknID = $value3[6];
		my $packageid = $value3[8];

		my $wLanId = wLanFromUser($usersID);


		$sql = "SELECT OTHERDATA->>'"."\$".".DisconnectOnDataLimit' AS otherdata FROM PACKAGE WHERE PKGID = '$packageid'";
		&radiusd::radlog($info_log, "$sql.");
		$chkh = $dbh->prepare($sql);$chkh->execute;
		my ($otherdata) =  $chkh->fetchrow_array();

		if ($volume == 0 && $otherdata eq "true") {
			# php hook disabled (not used on this server): system("php $perl_script_dir/disconnect.php $usersID $usersID $groupid &");
		}


		$sql="insert into CDRS (USERID,SESSIONID,MULTI_SESSION_ID,NASID,CLIENTIP,CALLEDSTATIONID,MAC,WLAN,ACCTSTATUSTYPE,".
		"PREDOWNLOAD,DOWNLOAD,PREUPLOAD,UPLOAD,SESSIONTIME,EVENTTIME,GMT,WISPRLOCID,LOCATIONID,TOKENID,USERDATA,VLANID,MASTER_USER) values (".
		"'$usersID','$sessionid','$multisessionid','$nasid','$framedip','$calledstationid','$mac','$wLanId',3,$downloadDB,$downloadr,$uploadDB,$uploadr,$sessionTimer,now(),UTC_TIMESTAMP(),'$locationIDGroup','$locationID','$TocknID','$userData','$vlanid','$masterAcc')";
		&radiusd::radlog($info_log, "$sql.");
		$chkh = $dbh->prepare($sql);$chkh->execute;$chkh->finish;


            if (length($masterAcc) > 0) {
                $sql="update USER_MASTER set VOLUMEQTA=if((VOLUMEQTA-($download+$upload)) >0,(VOLUMEQTA-($download+$upload)),0) WHERE USERID='$masterAcc'";
                &radiusd::radlog($info_log, "$sql.");
			    $chkh = $dbh->prepare($sql);
                $chkh->execute;
                $chkh->finish;

			$sql = "SELECT  VOLUMEQTA , PACKAGEID FROM USER_MASTER where USERID='$masterAcc'";
			&radiusd::radlog($info_log, "$sql.");
			$chkh = $dbh->prepare($sql);$chkh->execute;
			my ($volume , $packageid) = $chkh->fetchrow_array();

			$sql = "SELECT OTHERDATA->>'"."\$".".DisconnectOnDataLimit' AS otherdata FROM PACKAGE WHERE PKGID = '$packageid'";
			&radiusd::radlog($info_log, "$sql.");
			$chkh = $dbh->prepare($sql);$chkh->execute;
			my ($otherdata) =  $chkh->fetchrow_array();

			if ($volume == 0 && $otherdata eq "true") {
						$sql = "SELECT USERID , PASSWORD , GROUPID FROM USERS WHERE MASTER_USER = '$masterAcc'";

						&radiusd::radlog($info_log, "$sql.");
						$chkh = $dbh->prepare($sql);$chkh->execute;

					while (my ($userid, $password, $groupid) = $chkh->fetchrow_array()) {
						# php hook disabled (not used on this server): system("php $perl_script_dir/disconnect.php $usersID $usersID $groupid &");
					}
			}            

		if(!isprivate()) {
			#add to termination list if quata exccede
			&radiusd::radlog($info_log, "$value3[3].($download+$upload)");
			if($value3[3]<($download+$upload)){
				&radiusd::radlog($info_log, "Qaota exceede. will terminate.$sessionid. MultiID .$multisessionid");

				my $sql_ses_terminate = "INSERT INTO `SESSION_TERMINATE` (`USERID`,`USER_LOCID`,`USER_DATA`,`STATUS`,`REASON`,`REQ_DATE`) VALUES('$usersID','$locid','{\"CALLEDSTATIONID\":$calledstationid}',1,'VOL Quata excceede',NOW())";
				&radiusd::radlog($info_log, "$sql_ses_terminate.");
				$chkh = $dbh->prepare($sql_ses_terminate);$chkh->execute;$chkh->finish;
			}
		}
				
		# clientInfoSaveBD('accounting update ok','Ok');
		$RAD_REPLY{'Accounting-Response'} = '1';
		$RAD_REPLY{'Reply-Message'} = "Accounting update ok";

        return RLM_MODULE_OK;
	}		
	
	}
}


sub accounting_start {
        # For debugging purposes only
       #&log_request_attributes;
        # You can call another subroutine from here
        # &test_call;
    my $fall_log = RAD_LOG_DEBUG;
    my $success_log = RAD_LOG_DEBUG;
    my $info_log = RAD_LOG_INFO; 	
    my $update = ''; 
	my $sql="";
	my $errMessage="";
    delete $RAD_REPLY{'Reply-Message'};
	my $download=0;
	my $upload=0;
	my $sessionTime=0;
	my $userid=$RAD_REQUEST{'User-Name'};
	my $mac=$RAD_REQUEST{'Calling-Station-Id'};
	my $sessioinid=$RAD_REQUEST{'Acct-Session-Id'};
	my $nasid=$RAD_REQUEST{'NAS-Identifier'};
	my $framedip=$RAD_REQUEST{'Framed-IP-Address'};

	my $calledstationid = $RAD_REQUEST{'Called-Station-Id'};
	# my $mac=$RAD_REQUEST{'Calling-Station-Id'};
	my $eventtime =$RAD_REQUEST{'Event-Timestamp'};
	my $interim = $RAD_REQUEST{'Acct-Interim-Interval'};
	my $vlanid = $RAD_REQUEST{'Ruckus-VLAN-ID'};
	if($vlanid eq ''){
		$vlanid = '100';
	}
	my $multisessionid = $RAD_REQUEST{'Acct-Multi-Session-Id'};
	if($multisessionid eq ''){
		$multisessionid = $sessioinid;
	}
	
	my $usersID = getUserID();
	# my $locid = getLocid();
	
	my $ssid = substr($calledstationid, 18);
	if($ssid eq ''){
		$ssid = substr($multisessionid, index($multisessionid, '-') + 1);	
	}
	
    ##
    # Check DB Connect
    ##
    if( ! $conn_valid ) 
    {
        &conn_db; ## repair the Conncetion
        if (! $conn_valid ) {
            $RAD_REPLY{'Reply-Message'} = "Reject.Service Error";
            &radiusd::radlog($fall_log, "User $usersID reject.DB Connect Error.");
            return RLM_MODULE_REJECT;
        }
    }
	
	if($conn_valid){

		my ($location, $locationIDGroup, $locationID) = locationDataFromUser($usersID);

		if($interim == 0){$interim = 900}

		$sql="SELECT COUNT(USERID) AS CNT, DOWNLOAD, UPLOAD FROM RADONLINE where USERID='$usersID'";
		&radiusd::radlog($info_log, "$sql.");
		$chkh = $dbh->prepare($sql);$chkh->execute;
		my @value = $chkh->fetchrow_array();
		
		my $preUplodad = 0;
		my $preDownload = 0;

		# $sql = "SELECT L.BUSID, U.GROUPID FROM LOCATION L, USERS U WHERE L.LOCID = U.LOCID AND U.USERID='$usersID'";
		$sql = "SELECT L.BUSID, U.GROUPID, U.STATUS FROM LOCATION L JOIN USERS U ON L.LOCID = U.LOCID WHERE U.USERID='$usersID'";
		

		&radiusd::radlog($info_log, "$sql.");
		$chkh = $dbh->prepare($sql);$chkh->execute;
		my ($busid , $groupid, $userid_status) =  $chkh->fetchrow_array();


			### Added called-station-id to get user connected AP MAC
			#my $AP_MAC = split /:/, $calledstationid;
 
			my $AP_MAC;
			if ($calledstationid =~ /^([A-Fa-f0-9]{2}-){5}[A-Fa-f0-9]{2}/) {
    				my ($mac_part) = $calledstationid =~ /^(([A-Fa-f0-9]{2}-){5}[A-Fa-f0-9]{2})/;
    				$AP_MAC = join(':', split /-/, $mac_part); 
			} else {
    				$AP_MAC = undef; 
			}	

		if($value[0]==1){

			$sql = "UPDATE `RADONLINE` SET `MAC`='$mac',SESSIONID='$sessioinid', MULTISESSIONID='$multisessionid',FRAMED_IP='$framedip',`NAS_IDENTIFIER`='$nasid', DOWNLOAD=0, UPLOAD=0,SESSIONTIME=0,`WISPR_LOCATIONID`='$locationIDGroup', LOCATIONID='$locationID',`TIMESTAMP`=NOW(),INTERIM='$interim',SSID='$ssid' , GROUPID = '$groupid', BUSID = '$busid', `AP_MAC`='$AP_MAC'  WHERE `USERID`='$usersID'"; 
			$preDownload = $value[1];
			$preUplodad = $value[2];
		}else {

    			my $last_char = substr($locationIDGroup, -1);

			    my $network_type;
    			if ($last_char eq 'P') {
        			$network_type = 'PRIVATE';
    			} elsif ($last_char eq 'G') {
    			    $network_type = 'GUEST';
    			} elsif ($last_char eq 'R') {
    			    $network_type = 'RESIDENT';
    			} else {
    			    $network_type = 'GUEST';
    			}

			$sql = "INSERT INTO `RADONLINE` (`USERID`, `MAC`,SESSIONID, MULTISESSIONID,FRAMED_IP,`NAS_IDENTIFIER`, DOWNLOAD, UPLOAD,SESSIONTIME,`WISPR_LOCATIONID`, LOCATIONID,`TIMESTAMP`,INTERIM,SSID,GROUPID, NETWORK_TYPE , BUSID, `AP_MAC`)". 
				"VALUES ('$usersID', '$mac','$sessioinid','$multisessionid', '$framedip','$nasid', 0,0,0 ,'$locationIDGroup','$locationID' ,NOW(), '$interim', '$ssid' , '$groupid' , '$network_type' , '$busid','$AP_MAC' )";
		}

		&radiusd::radlog($info_log, "$sql.");
		$chkh = $dbh->prepare($sql);$chkh->execute;$chkh->finish;

		$sql="update USERS set MAC='$mac',FIRSTLOGIN=ifnull(now(),FIRSTLOGIN),VLAN='$vlanid' where USERID='$usersID'";
		&radiusd::radlog($info_log, "$sql.");
		$chkh = $dbh->prepare($sql);$chkh->execute;$chkh->finish;

		# get user data from database
		$sql = "SELECT USERPROFILE,MASTER_USER,TOKEN_REF FROM USERS WHERE USERID ='$usersID'"; 
		$chkh = $dbh->prepare($sql);$chkh->execute;
		my @value = $chkh->fetchrow_array();

		my $wLanId = wLanFromUser($usersID);

		$sql="insert into CDRS (USERID,SESSIONID,MULTI_SESSION_ID,NASID,CLIENTIP,CALLEDSTATIONID,MAC,WLAN,ACCTSTATUSTYPE,".
			"PREDOWNLOAD,DOWNLOAD,PREUPLOAD,UPLOAD,SESSIONTIME,EVENTTIME,GMT,WISPRLOCID,LOCATIONID,TOKENID,USERDATA,VLANID,`MASTER_USER`) values (".
			"'$usersID','$sessioinid','$multisessionid','$nasid','$framedip','$calledstationid','$mac','$wLanId',1,'$preDownload',0,'$preUplodad',0,0,now(),UTC_TIMESTAMP(),'$locationIDGroup','$locationID','$value[2]','$value[0]','$vlanid','$value[1]')";
		&radiusd::radlog($info_log, "$sql.");
		$chkh = $dbh->prepare($sql);$chkh->execute;$chkh->finish;	
		$errMessage=$usersID."Accounting okay";						
		$RAD_REPLY{'Reply-Message'} = $errMessage;
		# clientInfoSaveBD('Accounting start ok','Ok');

		$RAD_REPLY{'Accounting-Response'} = '1';
		$RAD_REPLY{'Reply-Message'} = "Accounting start ok";
		return RLM_MODULE_OK;
	}		
	
}



sub accounting_stop {
        # For debugging purposes only
       #&log_request_attributes;
        # You can call another subroutine from here
        # &test_call;

	my $fall_log = RAD_LOG_DEBUG;
    my $success_log = RAD_LOG_DEBUG;
    my $info_log = RAD_LOG_INFO; 	
    my $update = ''; 
	my $sql="";
	my $errMessage="";
	my $download=0;
	my $upload=0;
	my $downloadDB=0;
	my $uploadDB=0;
	my $sessionTime=0;
    delete $RAD_REPLY{'Reply-Message'};

	my $userid=$RAD_REQUEST{'User-Name'};
	# my $mac=$RAD_REQUEST{'Calling-Station-Id'};
	my $sessionid=$RAD_REQUEST{'Acct-Session-Id'};
	my $nasid=$RAD_REQUEST{'NAS-Identifier'};
	my $framedip=$RAD_REQUEST{'Framed-IP-Address'};

	my $mac=$RAD_REQUEST{'Calling-Station-Id'};
	my $uploadr=$RAD_REQUEST{'Acct-Input-Octets'};
	my $downloadr=$RAD_REQUEST{'Acct-Output-Octets'};
	my $sessionTimer=$RAD_REQUEST{'Acct-Session-Time'};
	my $calledstationid = $RAD_REQUEST{'Called-Station-Id'};
	my $eventtime =$RAD_REQUEST{'Event-Timestamp'};
	my $interim = $RAD_REQUEST{'Acct-Interim-Interval'};
	my $vlanid = $RAD_REQUEST{'Ruckus-VLAN-ID'};
	if($vlanid eq ''){
		$vlanid = '100';
	}
	my $multisessionid = $RAD_REQUEST{'Acct-Multi-Session-Id'};
	if($multisessionid eq ''){
		$multisessionid = $sessionid;
	}
	
	my $usersID = getUserID();
	my ($location,$locationIDGroup,$locationID) = locationDataFromUser($usersID);
    ##
    # Check DB Connect
    ##
    if( ! $conn_valid ) 
    {
        &conn_db; ## repair the Conncetion
        if (! $conn_valid ) {
            $RAD_REPLY{'Reply-Message'} = "Reject.Service Error";
            &radiusd::radlog($fall_log, "User $usersID reject.DB Connect Error.");
            return RLM_MODULE_REJECT;
        }
    

		
    
    }
	
	if($conn_valid){
		$sql="SELECT COUNT(USERID) AS CNT FROM RADONLINE where USERID='$usersID' GROUP BY USERID,WISPR_LOCATIONID";
		&radiusd::radlog($info_log, "$sql.");
		$chkh = $dbh->prepare($sql);$chkh->execute;
		my @value = $chkh->fetchrow_array();
		
		if($value[0]==1){

			$sql="select R.DOWNLOAD,R.UPLOAD,R.SESSIONTIME,U.USERPROFILE,U.`MASTER_USER`,U.`TOKEN_REF` from RADONLINE R JOIN USERS U ON R.`USERID` = U.`USERID` where R.USERID='$usersID' ";
			&radiusd::radlog($info_log, "$sql");
			$chkh = $dbh->prepare($sql);$chkh->execute;
			my @value3 = $chkh->fetchrow_array();

			$downloadDB = $value3[0];
			$uploadDB = $value3[1];

			$download=$downloadr-$downloadDB;
			$upload=$uploadr-$uploadDB;
			$sessionTime=$sessionTimer-$value3[2];
			$sql="update USERS set VOLUMEQTA=if((VOLUMEQTA-($download+$upload)) >0,(VOLUMEQTA-($download+$upload)),0),".
				"TIMEQTA=if((TIMEQTA-$sessionTime) > 0,(TIMEQTA-$sessionTime),0) ".
				" where USERID='$usersID'";
			&radiusd::radlog($info_log, "$sql.");
			$chkh = $dbh->prepare($sql);$chkh->execute;$chkh->finish;

			my $wLanId = wLanFromUser($usersID);

			$sql="insert into CDRS (USERID,SESSIONID,MULTI_SESSION_ID,NASID,CLIENTIP,CALLEDSTATIONID,MAC,WLAN,ACCTSTATUSTYPE,".
			"PREDOWNLOAD,DOWNLOAD,PREUPLOAD,UPLOAD,SESSIONTIME,EVENTTIME,GMT,WISPRLOCID,LOCATIONID,TOKENID,USERDATA,VLANID,MASTER_USER) values (".
			"'$usersID','$sessionid','$multisessionid','$nasid','$framedip','$calledstationid','$mac','$wLanId',2,$downloadDB,$downloadr,$uploadDB,$uploadr,$sessionTimer,now(),UTC_TIMESTAMP(),'$locationIDGroup','$locationID','$value3[5]','$value3[3]','$vlanid','$value3[4]')";
			&radiusd::radlog($info_log, "$sql.");
			$chkh = $dbh->prepare($sql);$chkh->execute;$chkh->finish;	
				
		}
	
		$sql="delete from RADONLINE where MAC='$mac'";
		&radiusd::radlog($info_log, "$sql.");
		$chkh = $dbh->prepare($sql);$chkh->execute;$chkh->finish;
		
	}
		
		# clientInfoSaveBD('Accounting stop ok','Ok');
		$RAD_REPLY{'Accounting-Response'} = '1';
		$RAD_REPLY{'Reply-Message'} = "Accounting stop ok";
        return RLM_MODULE_OK;
}



# Function to handle checksimul
sub checksimul {
        # For debugging purposes only
#       &log_request_attributes;

        return RLM_MODULE_OK;
}

# Function to handle pre_proxy
sub pre_proxy {
        # For debugging purposes only
#       &log_request_attributes;

        return RLM_MODULE_OK;
}

# Function to handle post_proxy
sub post_proxy {
        # For debugging purposes only
#       &log_request_attributes;

        return RLM_MODULE_OK;
}

# Function to handle post_auth
sub post_auth {
        # For debugging purposes only

        $RAD_REPLY{'Reply-Message'} = "Hi, I Changed It.";
        return RLM_MODULE_OK;
}

# Function to handle xlat
sub xlat {
        # For debugging purposes only
#       &log_request_attributes;

        # Loads some external perl and evaluate it
        my ($filename,$a,$b,$c,$d) = @_;
        &radiusd::radlog(1, "From xlat $filename ");
        &radiusd::radlog(1,"From xlat $a $b $c $d ");
        local *FH;
        open FH, $filename or die "open '$filename' $!";
        local($/) = undef;
        my $sub = <FH>;
        close FH;
        my $eval = qq{ sub handler{ $sub;} };
        eval $eval;
        eval {main->handler;};
}

# Function to handle detach
sub detach {
        # For debugging purposes only
#       &log_request_attributes;

        # Do some logging.
        &radiusd::radlog(0,"rlm_perl::Detaching. Reloading. Done.");
}

sub validateCHAP{
	my $username = $_[0];
	my $password= $_[1];
	my $chappass = $_[2];
	my $chapchallange = $_[3];
	my $chalP=substr($chapchallange,2);
	my $chapid= pack('c*',hex (substr ($chappass,2,2)));
	my $chapchallangeC =  pack('H*',$chalP);
	my $calc=Digest::MD5::md5($chapid.$password.$chapchallangeC);
	&radiusd::radlog(RAD_LOG_INFO, "#".$username."#".$chapid."#pass#".$password."#chappass#".$chappass."#challange#".$chapchallange);
	&radiusd::radlog(RAD_LOG_INFO, unpack('H*',$calc));
	my $chappassP=substr($chappass,4);
	my $calcP=unpack('H*',$calc);
	&radiusd::radlog(RAD_LOG_INFO, "#CHAPPASS#".$chappassP."#CALCPASS#".$calcP);
	if($calcP == $chappassP){

		return 1;
	}else{
		return 0;
	}
}

sub isMAC{
	my $username = $_[0];
	if($username =~/^([0-9A-Fa-f]{2}[:-]?){5}([0-9A-Fa-f]{2})$/){
		return 1;
	}else{
		return 0;
	}
}




### User requests save in database. - added on 2016-11-10
sub clientInfoSaveBD{

	my $fall_log = RAD_LOG_DEBUG;      
	my $sql="";
	my $errMessage="";
	my $service_type="";
	my $userid=$RAD_REQUEST{'User-Name'};
	my $mac=$RAD_REQUEST{'Calling-Station-Id'};
	my $sessionid=$RAD_REQUEST{'Acct-Session-Id'};
	my $nasid=$RAD_REQUEST{'NAS-Identifier'};
	my $framedip=$RAD_REQUEST{'Framed-IP-Address'};
	my $wisprid=$RAD_REQUEST{'WISPr-Location-ID'};
	my $mac=$RAD_REQUEST{'Calling-Station-Id'};		
	my $calledstationid = $RAD_REQUEST{'Called-Station-Id'};
	my $eventtime =$RAD_REQUEST{'Event-Timestamp'};	
	my $multisessionid = $RAD_REQUEST{'Acct-Multi-Session-Id'};
	my $terminateReason = $RAD_REQUEST{'Acct-Terminate-Cause'};
	
	my $usersID = getUserID();
	
	
	if(exists $RAD_REQUEST{'Acct-Status-Type'}){
	my $service_type=$RAD_REQUEST{'Acct-Status-Type'}; #Interim-Update/Stop
	}
	if(exists $RAD_REQUEST{'Service-Type'}){
	my $service_type=$RAD_REQUEST{'Service-Type'};#Login-User	
	}	
	if($multisessionid eq ''){
		$multisessionid = $sessionid;
	}
   ##
    # Check DB Connect
    ##
    if( ! $conn_valid ) 
    {
        &conn_db; ## repair the Conncetion
        if (! $conn_valid ) {
            $RAD_REPLY{'Reply-Message'} = "Reject.Service Error";
            &radiusd::radlog($fall_log, "User $usersID reject.DB Connect Error.");			
            return RLM_MODULE_REJECT;
        } 		
    }

	if($conn_valid){	
		my $messageinfo = $_[0];
		my $errortype = $_[1];		

			$sql="insert into CLIENTLOG (USERID,SESSIONID,MULTI_SESSION_ID,NASID,EVENTTIME,GMT,CLIENTIP,MAC,CALLEDSTATIONID,WISPRLOCID,SERVICE_TYPE,MESSAGE,INFOTYPE,TOKENID,USER_TERMINATE_REASON) ".
			" values ('$usersID','$sessionid','$multisessionid','$nasid',now(),UTC_TIMESTAMP(),'$framedip','$mac','$calledstationid','$wisprid','$service_type','$messageinfo','$errortype','','$terminateReason')";
			$chkh = $dbh->prepare($sql);$chkh->execute;$chkh->finish;
		
		if($errortype eq "Error"){
			$sql="insert into CLIENTLOG_ERROR (USERID,SESSIONID,MULTI_SESSION_ID,NASID,EVENTTIME,GMT,CLIENTIP,MAC,CALLEDSTATIONID,WISPRLOCID,SERVICE_TYPE,MESSAGE,INFOTYPE,TOKENID,USER_TERMINATE_REASON) ".
			" values ('$usersID','$sessionid','$multisessionid','$nasid',now(),UTC_TIMESTAMP(),'$framedip','$mac','$calledstationid','$wisprid','$service_type','$messageinfo','$errortype','','$terminateReason')";
			$chkh = $dbh->prepare($sql);$chkh->execute;$chkh->finish; 		
		}		
		
	 }else{
		$errMessage="System Error.DB Fail";
		$RAD_REPLY{'Reply-Message'} = $errMessage;
		 &radiusd::radlog($fall_log, "User $usersID reject".$errMessage);
		return RLM_MODULE_REJECT;
		}	
	
	}
	
	
	
	
sub getUserID{

	# my $user_id = '';
	# my $tocken_id = '';
	# my $specialC = '--';
	my $data=$RAD_REQUEST{'User-Name'}; # Radius User ID sent by NAS
	# 
	return $data;
	# if (index($data, $specialC) != -1) { # with special charactor
	# 	my @values = split($specialC, $data);
	# 		if( length $values[0] ) {
	# 				$user_id = $values[0];
	# 				return $user_id;
	# 			}
	# 		else{
	# 				$user_id = '';
	# 				return $user_id;
	# 			}					 
	# }
	# else{  # no special charactor
	# 	$user_id = $data;
	# 	return $user_id;	  
	# }
}


sub getTockenID{
	return "";
	# my $user_id = '';
	# my $tocken_id = '';
	# my $specialC = '--';
	# my $data=$RAD_REQUEST{'User-Name'}; # Radius User ID sent by NAS
	# if (index($data, $specialC) != -1) { # with special charactor
	# 	my @values = split($specialC, $data);	
	# 		if( length $values[1] ) {
	# 				$tocken_id = $values[1];
	# 				return $tocken_id;
	# 			}
	# 		else{
	# 				$tocken_id = '';
	# 				return $tocken_id;
	# 			}		 
	# }
	# else{  # no special charactor
	# 	$tocken_id = '';	
	# 	return $tocken_id;	
	# }
}

# >>>>>> RUIJIE CHANGE 1 of 3: new helper is_ruijie() - detects a Ruijie device <<<<<<
# Ruijie APs/ACs put their vendor (ID 4881) attributes in every request: raw names such as
# Attr-26.4881.190 (AP serial number) or dictionary names such as Ruijie-AP-MAC.
sub is_ruijie{
	foreach my $k (keys %RAD_REQUEST){
		return 1 if $k =~ /^(?:Attr-26\.4881\.|Ruijie-)/;
	}
	return 0;
}
# >>>>>> END RUIJIE CHANGE 1 <<<<<<

sub locationID{
	my $locid = "";
	if(exists $RAD_REQUEST{'Ruckus-Location'}){
		$locid = $RAD_REQUEST{'Ruckus-Location'};
	}
	elsif(exists $RAD_REQUEST{'Meraki-Network-Name'}) {
		$locid = $RAD_REQUEST{'Meraki-Network-Name'};
	}
	elsif(exists $RAD_REQUEST{'NAS-Identifier'}){
		$locid = $RAD_REQUEST{'NAS-Identifier'};
	}
	# >>>>>> RUIJIE CHANGE 2 of 3: Ruijie fallback - location taken from the username (last choice, only if no Ruckus/Meraki/NAS-Identifier) <<<<<<
	elsif(is_ruijie() && getUserID() =~ /^[0-9A-Fa-f]{12}([A-Za-z0-9]+)$/){
		# Ruijie standalone APs cannot send NAS-Identifier. The portal builds the
		# username as <MAC 12 hex><LOCID>, so the location is the part after the MAC.
		$locid = $1;
	}
	# >>>>>> END RUIJIE CHANGE 2 <<<<<<

	return $locid;
}

sub locationIDGroup{
	
	my $locid = locationID();
	
	my $netType = networkPrefix();
	my $result = $netType eq "G" ? $locid : $locid.$netType;
	return $result;
}

sub isprivate{
	if(exists $RAD_REQUEST{'Ruckus-Wlan-Name'}){
		my $nt = networkPrefix();
		return $nt eq 'P';
	} elsif(exists $RAD_REQUEST{'NAS-Identifier'}){
		my $nas_id_string = $RAD_REQUEST{'NAS-Identifier'};
		return check_nas_id_in_private_format($nas_id_string)
	}
	else{
		return 0;
	}
	
}

sub check_nas_id_in_private_format {
    my $string = shift;
    return $string =~ /^\d{12}P\d?$/;
}

sub networkType{
	my $prefix = networkPrefix();


	my $wlan = $RAD_REQUEST{'Ruckus-Wlan-Name'};
	my $string2 = $wlan; # Replace this with your input string
	$string2 =~ s/(guest|private|resident)-(\d+)/\E$2/g;
	# $string =~ s/(\w)(\d+)/$1$2/g;

	return $prefix.$string2;
}

sub networkPrefix{
	# >>>>>> RUIJIE CHANGE 3 of 3: Ruijie sends no Ruckus-Wlan-Name; the LOCID already carries the network type (e.g. G1) <<<<<<
	return "" if is_ruijie();
	# >>>>>> END RUIJIE CHANGE 3 <<<<<<
	my $wlan = $RAD_REQUEST{'Ruckus-Wlan-Name'};
	my $string =$wlan; # Replace this with your input string
	$string =~ /^(guest|private|resident)-/;
	my $prefix = uc(substr($1, 0, 1)); # Convert the first letter of the prefix to uppercase
	return $prefix;
}

sub locationDataFromUser{
	my ($username) = @_;

    # Perform operations
    my $substring1 = substr($username, 12, 12);

	my $substring2 = substr($username, 12, 13);
	$substring2 =~ s/G$//;

	my $substring3 = substr($username, 12);

    # Return a list of results
    return ($substring1, $substring2, $substring3);
}

sub wLanFromUser {
    my $input_string = shift;

    # Extract the relevant parts of the string
    my ($prefix, $id_type, $id_number) = ($input_string =~ /(.*?)(\w)(\d+)$/);

    # Construct the output string based on the ID type and number
    my $output_string = '';
    if ($id_type eq 'G') {
        $output_string = "guest-${id_number}";
    } elsif ($id_type eq 'P') {
        $output_string = "private-${id_number}";
    } elsif ($id_type eq 'R') {
        $output_string = "resident-${id_number}";
    } else {
        # Handle any unexpected ID types here
        $output_string = "unknown-${id_number}";
    }

    return $output_string;
}


sub self_path {
	return dirname(__FILE__);
}
