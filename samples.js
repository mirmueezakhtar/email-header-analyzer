// Made up messages with reserved addresses, for the example buttons and the tests.
export const REAL = `Delivered-To: sana@example.org
Received: by 2002:a05:6000:1a47:b0:42b:3090:bc99 with SMTP id t7csp1; Mon, 21 Dec 2026 02:15:09 -0800 (PST)
Return-Path: <bounces+123@mailer.example.net>
Received: from o1.mailer.example.net (o1.mailer.example.net. [198.51.100.24])
        by mx.google.com with ESMTPS id a1b2c3 for <sana@example.org>
        (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256);
        Mon, 21 Dec 2026 02:15:08 -0800 (PST)
Received: from app-7.internal (unknown [10.4.0.12])
        by o1.mailer.example.net (Postfix) with ESMTP id 4XyZ
        for <sana@example.org>; Mon, 21 Dec 2026 10:15:05 +0000 (UTC)
Authentication-Results: mx.google.com;
       dkim=pass header.i=@github.com header.s=s1 header.b=Ab3dEf;
       spf=pass (google.com: domain of bounces+123@mailer.example.net designates 198.51.100.24 as permitted sender) smtp.mailfrom="bounces+123@mailer.example.net";
       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=github.com
Date: Mon, 21 Dec 2026 10:15:04 +0000
From: GitHub <noreply@github.com>
To: sana@example.org
Message-ID: <42@github.com>
Subject: =?UTF-8?Q?Your_weekly_digest_=E2=80=93_3_new_stars?=
`;

export const FAKE = `Delivered-To: sana@example.org
Return-Path: <www-data@vps-88.example.com>
Received: from vps-88.example.com (vps-88.example.com. [203.0.113.45])
        by mx.google.com with ESMTP id x9y8z7 for <sana@example.org>;
        Mon, 21 Dec 2026 03:40:12 -0800 (PST)
Received: from localhost (localhost [127.0.0.1])
        by vps-88.example.com (Postfix) with SMTP id 11AA22; Mon, 21 Dec 2026 11:40:10 +0000 (UTC)
Authentication-Results: mx.google.com;
       spf=softfail (google.com: domain of transitioning www-data@vps-88.example.com does not designate 203.0.113.45 as permitted sender) smtp.mailfrom=www-data@vps-88.example.com;
       dmarc=fail (p=NONE sp=NONE dis=NONE) header.from=meezanbank-alerts.example
From: "Meezan Bank" <security@meezanbank-alerts.example>
Reply-To: meezan.helpdesk@gmail.com
To: sana@example.org
Subject: =?UTF-8?B?WW91ciBhY2NvdW50IGlzIGJsb2NrZWQ=?=
Date: Mon, 21 Dec 2026 11:40:09 +0000
X-Mailer: PHPMailer 5.2.9
`;
