/* Spot the Scam, Hard mode: messages built the way real scams work in the UK.
   Everything is invented. Brands are fictional; web addresses end in .example
   (reserved, so none of them can be a real site); phone numbers come from the
   ranges Ofcom keeps for drama, so none can ring a real person.

   Each message has:
     channel  SMS, WhatsApp, Email or Call; or Web and QR for something on a
              screen in front of you (a web page, a QR code) rather than a message
     context  what you'd really know (your bank, what you're expecting)
     thread   earlier messages in the same conversation (not tappable)
     from     the full sender details, revealed when the player taps the sender
     stake    for scams, an example of what was at risk (shown as a game score)
     parts    plain text, red flags {t, why}, and links {link, url, why?}:
              tapping a link shows where it really goes, like a long-press. */
window.OzoneGameHard = [
  /* ---------------- scams ---------------- */
  {
    id: 'h-thread-spoof', scam: true, stake: 2400, cat: 'bank', channel: 'SMS', sender: 'Northgate',
    from: "Sender name: Northgate. It's a name, not a phone number.",
    context: 'You bank with Northgate Bank. The number on the back of your card is 03069 990100.',
    thread: [
      { who: 'them', text: 'Northgate: 482 910 is your code to log in. Never share it with anyone.', time: 'Mon 18:02' },
      { who: 'them', text: 'Northgate: You paid £12.40 to CITYTRANSIT. Not you? Call the number on your card.', time: 'Tue 08:15' }
    ],
    time: 'Today 21:14',
    parts: ['Northgate: ', { t: 'A new device was added to your online banking at 21:09.', why: 'A scary security event is the hook. It makes you act before you think.' },
      ' If this was NOT you, ', { t: 'call our fraud team now on 03069 990482', why: "Not the number on your card. A real alert sends you to the number you already have." },
      ' quoting ref NG-4471.'],
    lesson: "Sitting in your bank's real thread proves nothing: sender names can be faked. Call the number on your card, or 159."
  },
  {
    id: 'h-spoof-call', scam: true, stake: 1280, cat: 'bank', channel: 'Call', sender: 'Northgate Bank',
    from: "Caller ID: Northgate Bank, 03069 990100.",
    context: 'You bank with Northgate Bank. The number on the back of your card is 03069 990100.',
    time: 'Incoming call · 2 min 40 s',
    parts: ['“Hello, this is James from the Northgate fraud team. ', { t: "We've stopped a payment of £1,280 to an online electronics shop.", why: 'A large payment you never made puts you in a panic.' },
      ' To cancel it, ', { t: "I'm sending you a one-time passcode. Please read it back to me.", why: "A bank will never ask you to read out a code. That code would approve the scammer's payment." },
      ' ', { t: "Please stay on the line, it'll only take a minute.", why: "Keeping you on the call stops you hanging up to check." }, '”'],
    lesson: "The number on screen matched the card, and it was still fake. If a caller asks for a code, it's fraud. Hang up and call 159."
  },
  {
    id: 'h-whatsapp-code', scam: true, stake: 500, cat: 'account', channel: 'WhatsApp', sender: 'Aunty Meera', known: true,
    from: "Saved contact: Aunty Meera, +44 7700 900612.",
    context: 'A text arrived a moment ago: "WhatsApp code 381-204. Don\'t share this code with others."',
    thread: [
      { who: 'them', text: 'Lovely to see you all on Sunday x', time: 'Sun 19:40' },
      { who: 'me', text: 'You too! Thanks for the food 😊', time: 'Sun 19:52' }
    ],
    time: 'Today 10:03',
    parts: ['Hi love, ', { t: "sorry, I've sent you a 6-digit code by mistake", why: "Nobody can send you a WhatsApp code by mistake. It was sent because someone is trying to log in as you." },
      ', ', { t: 'can you send it back to me?', why: "Sending the code hands over your WhatsApp account. The scammer then messages everyone in your contacts." },
      ' ', { t: 'Quick as I need it now x', why: 'Urgency, even from a familiar name.' }],
    lesson: 'Her account had been taken over, and this is how it spreads. Never share a WhatsApp code with anyone, even family. Call them on a number you know, and turn on two-step verification.'
  },
  {
    id: 'h-invoice', scam: true, stake: 1150, cat: 'bank', channel: 'Email', sender: 'City Lettings Accounts',
    from: 'From: City Lettings Accounts <accounts@city-lettings-uk.example>. Reply-To: payments.citylettings@freemail.example',
    context: 'Your letting agent is City Lettings, at citylettings.example. Your rent of £1,150 is due on the 1st.',
    subject: 'Important: change of bank details for rent payments',
    time: 'Today 09:41',
    parts: ['Dear tenant, ', { t: 'following our annual audit, our bank account has changed.', why: 'Changed bank details by email is the classic payment-diversion trick. Real firms rarely change their account.' },
      ' From this month, please pay rent to the new account in the attached PDF. ', { t: "Please don't call the office about this, as we're moving to a new phone system.", why: "It stops you checking with the real agent, which is the one thing that would expose the scam." },
      ' ', { t: 'Payments to the old account will be returned and may incur a late fee.', why: 'A threat to rush you.' },
      ' Kind regards, Accounts Team'],
    lesson: "Look at the sender: city-lettings-uk.example isn't citylettings.example. Before paying new bank details, call the agent on a number you already have."
  },
  {
    id: 'h-road-charge', scam: true, stake: 600, cat: 'gov', channel: 'SMS', sender: '+44 7700 900318',
    from: "From the mobile number +44 7700 900318.",
    context: 'You drove through a toll road last month. You think you paid, but you are not certain.',
    time: 'Today 13:22',
    parts: ['GOV.UK: ', { t: 'You have an unpaid road charge of £2.95.', why: 'A small, believable amount. They want your card details, not the £2.95.' },
      ' ', { t: 'A penalty of £70 applies after today.', why: 'A same-day deadline with a big penalty.' }, ' Pay now: ',
      { link: 'gov.uk.road-charge-pay.example/pay', url: 'https://gov.uk.road-charge-pay.example/pay', why: 'The name just before the first single slash is road-charge-pay.example. Real government sites end .gov.uk, right before that slash.' }],
    lesson: "Read the address up to the first single slash. Here that's road-charge-pay.example; everything to its left, including gov.uk, is decoration."
  },
  {
    id: 'h-redelivery', scam: true, stake: 600, cat: 'parcel', channel: 'SMS', sender: 'Parcelwise',
    from: "Sender name: Parcelwise. It's a name, not a phone number.",
    context: "You're expecting a parcel from Parcelwise this week. Parcelwise's website is parcelwise.example.",
    time: 'Today 16:05',
    parts: ['Parcelwise: we missed you today. Choose a new delivery slot at ',
      { link: 'parcelwise.example-redelivery.example/slot', url: 'https://parcelwise.example-redelivery.example/slot', why: 'The site is example-redelivery.example, not parcelwise.example. The real name has been added to the front.' },
      '. ', { t: 'A £1.20 redelivery fee applies.', why: 'A tiny fee is the hook. What they really want is the card details you type in to pay it.' }],
    lesson: "You really were expecting a parcel, and that's what makes it work. Rebook through the courier's app or website, typed in yourself."
  },
  {
    id: 'h-tickets', scam: true, stake: 140, cat: 'prize', channel: 'WhatsApp', sender: '+44 7700 900764',
    from: 'Not in your contacts. Number +44 7700 900764.',
    context: "You asked on a fans' page if anyone had two tickets for Saturday's sold-out gig. This person replied.",
    time: 'Today 20:17',
    parts: ["Hey! I've got 2 standing tickets, can't go any more. ", { t: '£140 for both, face value.', why: 'Face value for a sold-out gig is what makes it feel genuine, and too good to miss.' },
      ' ', { t: 'Bank transfer only, PayPal takes fees', why: "Steering you away from payment methods with buyer protection. Money sent by bank transfer to a stranger is the hardest to get back." },
      '. ', { t: "I'll send them as soon as the money lands, lots of people asking so first to pay gets them.", why: 'You pay first, and pressure from other "buyers" stops you thinking.' }],
    lesson: 'Buy resale tickets through official resale sites, and pay by card. Never bank-transfer a stranger for tickets.'
  },
  {
    id: 'h-recovery', scam: true, stake: 250, cat: 'invest', channel: 'Email', sender: 'Funds Recovery Unit',
    from: 'From: Funds Recovery Unit <cases@funds-recovery-unit.example>',
    context: 'Two months ago you lost £3,000 to a fake investment app, and you reported it.',
    subject: 'Case 22841: your lost funds have been traced',
    time: 'Today 11:30',
    parts: ['Dear client, ', { t: 'we have traced the £3,000 you lost', why: 'Scammers sell lists of people who have already been scammed. Knowing your loss proves nothing.' },
      ' and can return it within 5 working days. ', { t: 'We work alongside Report Fraud and the police.', why: 'Name-dropping official bodies to borrow their trust. Report Fraud and the police never ask you to pay a fee to get money back.' },
      ' ', { t: 'A refundable release fee of £250 is required to start.', why: 'Paying to get your money back is the recovery scam: a second scam aimed at people who were already scammed.' }],
    lesson: 'Nobody genuine charges you up front to recover scam losses. Talk to your bank, and keep your Report Fraud reference.'
  },
  {
    id: 'h-voice-note', scam: true, stake: 900, cat: 'family', channel: 'WhatsApp', sender: '+44 7700 900255',
    from: 'Not in your contacts. Number +44 7700 900255.',
    context: "Your son Arjun is at university. His usual number is saved in your phone. The voice note sounds just like him.",
    time: 'Today 23:48 · Voice note 0:21 (transcript)',
    parts: ['🎙 “Mum, it\'s me. ', { t: "I've crashed the car and the other driver's really angry.", why: 'A sudden emergency, late at night, to stop you thinking clearly.' },
      ' ', { t: 'Can you send £900 to his account so he doesn\'t call the police?', why: 'Money straight to a stranger\'s account, to make a problem disappear.' },
      ' ', { t: "My phone's broken, this is a mate's. Don't ring Dad.", why: 'An excuse for the new number, and secrecy so nobody can check.' }, '”'],
    lesson: 'Voices can now be copied with AI from a short clip of audio, such as a video online. Call him on his usual number, and agree a family password for emergencies.'
  },
  {
    id: 'h-button-link', scam: true, stake: 1500, cat: 'account', channel: 'Email', sender: 'Northgate Bank',
    from: 'From: Northgate Bank <alerts@northgate-bank.example>',
    context: 'You bank with Northgate Bank. Its website is northgate.example.',
    subject: 'Action needed: confirm a recent payment',
    time: 'Today 07:58',
    parts: ['We need you to confirm a payment of £640.00 made yesterday. ', { t: 'If we do not hear from you within 12 hours, your account will be restricted.', why: 'A deadline with a threat.' },
      ' ', { link: 'Review payment at northgate.example', url: 'https://northgate-secure-review.example/login', why: "The button says northgate.example, but it really goes to northgate-secure-review.example. The words on a button can say anything." },
      ' Thank you for banking with Northgate.'],
    lesson: 'Press and hold a link (or hover on a computer) to see where it really goes. Better still, open your banking app yourself.'
  },

  /* Newer tricks, seen in UK warnings in 2025 and 2026. In several of them the
     page or the text is real, and the scam is what you're asked to do with it. */
  {
    id: 'h-clickfix', scam: true, stake: 1800, cat: 'code', channel: 'Web', sender: 'Harbourtown News',
    from: "Address bar: https://harbourtown-news.example/council-tax-changes. It's the local news site you meant to visit. Real sites get hacked too.",
    context: "You're on a Windows laptop, opening a story on a local news site you've read for years. Before the story loads, this box appears.",
    time: 'Just now',
    parts: ['Verify you are human\n', { t: 'Unusual traffic has been detected from your network.', why: 'A made-up problem, so the odd steps that follow feel necessary.' },
      '\n\nTo continue:\n', { t: '1. Press the Windows key + R.', why: 'This opens Windows Run, a box that runs commands on your computer. A real "are you human?" check never needs keyboard shortcuts.' },
      '\n', { t: '2. Press Ctrl + V.', why: 'The page has already copied a hidden command for you. Pasting puts the attacker\'s command in the box.' },
      '\n', { t: '3. Press Enter to finish verification.', why: 'Enter runs the command. It downloads malware that can steal the passwords saved on your computer.' },
      '\n\nVerification ID: 7731-K'],
    lesson: "Real bot checks happen inside the page: tick a box, pick some pictures, or nothing at all. If a page asks you to press keys, paste or run anything, close the tab. If you already did it, disconnect from the internet and change your passwords from another device, starting with email."
  },
  {
    id: 'h-qr-parking', scam: true, stake: 180, cat: 'parking', channel: 'QR', sender: 'Parking machine QR',
    from: 'A sticker on the front of the pay machine, slightly crooked, stuck over part of the printed instructions.',
    context: "You've parked in a council car park in Kingsford. The council's sign says: pay at the machine, or use the ParkPay app (parkpay.example).",
    time: 'Car park · 10:12',
    parts: [{ t: 'Machine not taking cards? Scan to pay instantly.', why: 'Steers you away from the machine and the official app, the two ways the sign tells you to pay.' },
      ' ', { link: 'parkpay-uk-pay.example/kingsford', url: 'https://parkpay-uk-pay.example/kingsford?zone=4417', why: "The app's real site is parkpay.example. This one is parkpay-uk-pay.example: a different name with the real one tucked inside it." },
      ' ', { t: 'Pay within 10 minutes of parking to avoid a £70 penalty.', why: 'A fine you want to avoid, and a countdown to rush you.' }],
    lesson: 'Councils have warned about QR stickers on parking machines that lead to fake payment sites, some of which sign you up to monthly charges. Pay at the machine or in the app you installed yourself, and look at the address a QR code opens before you tap it.'
  },
  {
    id: 'h-task-job', scam: true, stake: 1420, cat: 'job', channel: 'WhatsApp', sender: '+44 7700 900871',
    from: 'Not in your contacts. Number +44 7700 900871. Profile name: "Olivia | Brightpath Talent".',
    context: "You're looking for work, and you put your CV on a job site last month.",
    time: 'Today 11:06',
    parts: ["Hi! I'm Olivia from Brightpath Talent. ", { t: 'We found your CV and have a remote part-time role for you.', why: "You never applied. A real recruiter contacts you about a named job at a named company." },
      ' ', { t: 'Just rate hotels in our app for 30–60 minutes a day and earn £80–£300 daily.', why: 'Big money for simple clicking. In a task scam the first small payouts are real, then you are told to top up your account to unlock your "earnings".' },
      ' ', { t: "Training is free, add my colleague on Telegram to start today", why: 'Moving you to another app, away from the platform where you could report them.' }, ' 😊'],
    lesson: "No real job pays you to like, rate or review things and then asks you to pay in to release your commission. Never pay to get a job or to withdraw earnings. Ignore it, block the number and report it to WhatsApp."
  },
  {
    id: 'h-ghost-pairing', scam: true, stake: 500, cat: 'code', channel: 'Web', sender: 'Photo link from Priya',
    from: 'Address bar: https://snapgallery-view.example/p/88213. Not WhatsApp, and not any photo site you use.',
    context: 'Priya, a colleague, sent you "Hey, I just found your photo! 😮" and a link on WhatsApp. You tapped it, the page asked for your phone number "to view it", and now shows this.',
    time: 'Just now',
    parts: ['Almost there! To protect your privacy, ', { t: "confirm it's you in WhatsApp before viewing.", why: 'A photo site has no reason to need your WhatsApp.' },
      ' ', { t: 'Open WhatsApp > Settings > Linked devices > Link with phone number instead', why: "These are the steps for adding a new computer to your WhatsApp. The computer you'd be adding is the scammer's." },
      ', ', { t: 'then enter this code: 7KQ4-2MZD', why: 'The code links their device to your account. They could read your chats and message your contacts as you, without your phone noticing.' }, '.'],
    lesson: "Linking a device hands someone your WhatsApp: messages, photos and contacts. Only enter a linking code when you're setting up WhatsApp on your own computer. Check Settings > Linked devices for anything you don't recognise, and turn on two-step verification. Priya's account was probably taken over the same way."
  },
  {
    id: 'h-wallet-code', scam: true, stake: 1200, cat: 'code', channel: 'SMS', sender: 'Northgate',
    from: "Sender name: Northgate. It's a name, not a phone number. This text really is from your bank.",
    context: 'A text about a missed parcel sent you to a website to pay a £1.45 redelivery fee. You typed in your Northgate card details and the site said: "We\'ve sent a code to verify this payment. Enter it below." Then this arrived.',
    thread: [{ who: 'them', text: 'Northgate: 482 910 is your code to log in. Never share it with anyone.', time: 'Mon 18:02' }],
    time: 'Today 15:37',
    parts: ['Northgate: 615 204 is your code ', { t: 'to add your Northgate card to PayWallet on a new device.', why: "You were paying a £1.45 fee, not adding your card to a phone. Whoever types this code in gets your card on their phone." },
      ' ', { t: "If you didn't ask for this, don't share this code.", why: "Your bank is telling you what's happening. Read what a code is for before you type it anywhere." }],
    lesson: "The text was genuine. The scam was the website: it used your card details to add your card to a phone wallet, and needed your code to finish. Never enter a code that's for something you aren't doing. Call your bank now on the number on your card, or 159."
  },
  {
    id: 'h-device-code', scam: true, stake: 3000, cat: 'code', channel: 'Email', sender: 'IT Service Desk',
    from: 'From: IT Service Desk <it-support@harbour-and-co-it.example>. Your work email ends @harbour.example.',
    context: "You work at Harbour & Co. Your work account sign-in page is login.harbour.example. You haven't asked IT for anything.",
    subject: '[EXTERNAL] Action required: your password expires today',
    time: 'Today 08:47',
    parts: [{ t: 'Your password expires today and your mailbox will be locked at 17:00.', why: 'A deadline with a threat, so you act before you think.' },
      ' To keep your current password, go to ', { link: 'login.harbour.example/device', url: 'https://login.harbour.example/device' },
      ' and ', { t: 'enter the code 4QX-7PLM.', why: "The attacker created this code on their own device. Typing it into your real sign-in page signs their device in to your account." },
      ' ', { t: 'You may be asked to approve the sign-in on your phone.', why: "You'd be approving their sign-in yourself, so your two-step check doesn't protect you." }],
    lesson: "The link really did go to your company's sign-in page. That's the trick: the code belonged to the attacker. Only enter a device code for a TV, app or computer you're setting up yourself, right now. Report the email to IT."
  },

  /* ---------------- genuine (and designed to make you doubt them) ---------------- */
  {
    id: 'h-real-alert', scam: false, cat: 'genuine', channel: 'SMS', sender: 'Northgate',
    from: "Sender name: Northgate. It's a name, not a phone number.",
    context: 'You bank with Northgate Bank. Earlier today you booked flights with SkyTravel for £249.',
    thread: [{ who: 'them', text: 'Northgate: 482 910 is your code to log in. Never share it with anyone.', time: 'Mon 18:02' }],
    time: 'Today 12:31',
    parts: ['Northgate: Did you try to pay £249.00 to SKYTRAVEL LTD? Reply Y if it was you, or N if not. We will never ask you to call a number in a text, share a code or move your money.'],
    lesson: "It's a payment you made, there's no link or number to call, and it asks for nothing but Y or N. If in doubt, you could still check in your banking app."
  },
  {
    id: 'h-real-delivery', scam: false, cat: 'genuine', channel: 'SMS', sender: 'Parcelwise',
    from: "Sender name: Parcelwise. It's a name, not a phone number.",
    context: "You ordered a lamp from Hartley Home. Their email said Parcelwise (parcelwise.example) will deliver it today.",
    time: 'Today 07:12',
    parts: ['Parcelwise: your parcel from Hartley Home arrives today, 13:00–14:00. Track it at ',
      { link: 'parcelwise.example/t/8KX2F', url: 'https://parcelwise.example/t/8KX2F' }, '.'],
    lesson: "You're expecting it, the link really goes to parcelwise.example, and it asks for no money or details."
  },
  {
    id: 'h-real-code', scam: false, cat: 'genuine', channel: 'SMS', sender: 'Northgate',
    from: "Sender name: Northgate. It's a name, not a phone number.",
    context: "You're logging in to Northgate online banking on your laptop right now, and it has asked for a code.",
    time: 'Now',
    parts: ["Northgate: 448 120 is your code to log in. It expires in 10 minutes. Never share it: Northgate staff will never ask you for it."],
    lesson: 'You asked for this code, so typing it into the bank\'s own website is fine. The danger is only when someone else asks you for it.'
  },
  {
    id: 'h-real-bill', scam: false, cat: 'genuine', channel: 'Email', sender: 'Brightline Energy',
    from: 'From: Brightline Energy <hello@brightline.example>',
    context: 'Your energy supplier is Brightline, at brightline.example. Prices went up across the market this winter.',
    subject: 'Your Direct Debit is changing',
    time: 'Yesterday 17:20',
    parts: ['Hi, from 1 March your monthly Direct Debit will change from £112 to £126, because of the new price cap. ',
      "You don't need to do anything. You can see the breakdown when you log in to your account at ",
      { link: 'brightline.example/account', url: 'https://brightline.example/account' }, '.'],
    lesson: "Unwelcome news isn't a scam sign. It comes from the supplier's own address, asks for nothing, and the link goes to brightline.example."
  },
  {
    id: 'h-real-flatmate', scam: false, cat: 'genuine', channel: 'WhatsApp', sender: 'Sam (flatmate)', known: true,
    from: "Saved contact: Sam (flatmate), +44 7700 900540. Two years of messages.",
    context: 'Sam is your flatmate. You split the bills every month, and the gas bill came this week.',
    thread: [
      { who: 'me', text: 'Gas bill came, did you see?', time: 'Wed 18:20' },
      { who: 'them', text: "Yep I'll pay it tonight", time: 'Wed 18:31' }
    ],
    time: 'Today 09:05',
    parts: ['Paid the gas, your half is £43.10. Send it whenever, no rush 👍'],
    lesson: "You expected it, it fits your conversation, and there's no pressure. Asking for money isn't a scam by itself: context is everything."
  },
  {
    id: 'h-real-call', scam: false, cat: 'genuine', channel: 'Call', sender: 'Northgate Bank',
    from: "Caller ID: Northgate Bank, 03069 990100.",
    context: 'You bank with Northgate Bank. The number on the back of your card is 03069 990100.',
    time: 'Incoming call · 1 min 10 s',
    parts: ["“Hello, it's Northgate Bank's fraud team. We've blocked a card payment that looked unusual. I won't ask for any codes, PINs or passwords. Please hang up and call the number on the back of your card, and we'll pick this up with you.”"],
    lesson: "Caller ID can be faked, so you can't trust the name on screen either way. This caller asks for nothing and tells you to call the number you already have: that's what a genuine fraud team does."
  },
  {
    id: 'h-real-captcha', scam: false, cat: 'genuine', channel: 'Web', sender: 'Tickethall checkout',
    from: 'Address bar: https://tickethall.example/checkout. You typed the address in yourself.',
    context: "You're buying concert tickets on Tickethall, a site you've used before. Before checkout, this appears.",
    time: 'Just now',
    parts: ["Quick check before you pay\nTick the box, then select every picture with a bus in it.\n\n☐ I'm not a robot"],
    lesson: 'This is what a real bot check looks like: it stays inside the page. Ticking a box or picking pictures is fine. Pressing shortcuts, pasting or running anything never is.'
  },
  {
    id: 'h-real-new-device', scam: false, cat: 'genuine', channel: 'SMS', sender: 'Northgate',
    from: "Sender name: Northgate. It's a name, not a phone number.",
    context: 'You bought a new laptop today and signed in to Northgate online banking on it for the first time, two minutes ago.',
    thread: [{ who: 'them', text: 'Northgate: 482 910 is your code to log in. Never share it with anyone.', time: 'Mon 18:02' }],
    time: 'Today 19:44',
    parts: ["Northgate: You signed in on a new device (Chrome on Windows) at 19:42. If this was you, there's nothing to do. If it wasn't, open the Northgate app or call the number on the back of your card."],
    lesson: "It matches what you just did, it gives no new number or link, and it asks for nothing. An alert like this means your bank is watching your account."
  },
  {
    id: 'h-real-recruiter', scam: false, cat: 'genuine', channel: 'Email', sender: 'Ellis Morgan, Kestrel Systems',
    from: 'From: Ellis Morgan <ellis.morgan@kestrelsystems.example>',
    context: "Last week you applied for a Support Analyst job through Kestrel Systems' own careers page, kestrelsystems.example/careers.",
    subject: 'Your application: Support Analyst',
    time: 'Today 14:20',
    parts: ["Hi, thanks for applying for the Support Analyst role. We'd like to invite you to a 30-minute video interview. Could you reply with two times that suit you next week? The job description and interview details are on your application page at ",
      { link: 'kestrelsystems.example/careers/applications', url: 'https://kestrelsystems.example/careers/applications' }, '. Best wishes, Ellis'],
    lesson: "You applied for this job, the email and the link both use the company's own domain, and nobody asks for money or moves you to another app."
  },
  {
    id: 'h-real-qr-menu', scam: false, cat: 'genuine', channel: 'QR', sender: 'Menu QR code',
    from: "Printed as part of the menu card, not a sticker on top. The person at the counter pointed it out when you sat down.",
    context: "You're in the Copper Kettle café. The menu says you can order and pay at your table or at the counter.",
    time: 'Table 12 · 12:35',
    parts: ["Scan to see today's specials and order from your table: ", { link: 'copperkettle.example/table/12', url: 'https://copperkettle.example/table/12' }],
    lesson: "It's printed into the menu, it opens the café's own address, and you can still pay at the counter if you'd rather. Still glance at the address before you pay for anything."
  }
];
