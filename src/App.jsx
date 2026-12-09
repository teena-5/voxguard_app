import React, { useState, useEffect, useRef } from 'react';
import {
  Shield,
  ShieldAlert,
  ShieldCheck,
  Volume2,
  VolumeX,
  Mail,
  MessageSquare,
  Scan,
  History,
  Settings,
  Home,
  Bell,
  Lock,
  Phone,
  User,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  Play,
  Square,
  Send,
  Sparkles,
  LogOut,
  ChevronRight,
  Sliders,
  Radio,
  Eye,
  EyeOff,
  RefreshCw,
  ExternalLink,
} from 'lucide-react';
import {
  requestGmailToken,
  revokeGmailToken,
  getGmailProfile,
  fetchRecentInbox,
} from './gmail.js';

const POLL_INTERVAL_MS = 20000;
// OAuth Client IDs are public identifiers (not secrets), so shipping one as the default is safe.
const DEFAULT_GOOGLE_CLIENT_ID =
  '786837799051-qrhehrp7d90evruj7jarv0bv64vmci11.apps.googleusercontent.com';
const loadJson = (key, fallback) => {
  try {
    const raw = localStorage.getItem(key);
    return raw ? JSON.parse(raw) : fallback;
  } catch {
    return fallback;
  }
};

// Turns `"Jane Doe" <jane@x.com>` into something that sounds natural when spoken.
const spokenSender = (from) => {
  const name = from.replace(/<.*>/, '').replace(/"/g, '').trim();
  return name || from.replace(/[<>]/g, '');
};

// --- Built-in Threat Analysis Engine ---
// Evaluates sender reputation, URL patterns, urgency triggers, and financial/credential harvesting cues
const analyzeMessageThreat = ({ type, sender, subject, body }) => {
  const fullText = `${sender} ${subject || ''} ${body}`.toLowerCase();
  const redFlags = [];
  let score = 5; // Baseline minimal score

  // 1. Urgency & Fear Triggers
  const urgencyPatterns = [
    {
      regex:
        /(urgent|immediately|24 hours|suspended|blocked|deactivated|expire|action required|verify now)/i,
      label: 'High-pressure urgency or account suspension threat',
      weight: 28,
    },
    {
      regex:
        /(kyc|pan card|aadhaar|ssn|social security|tax refund|irs|customs fee)/i,
      label: 'Sensitive identity / KYC credential harvesting',
      weight: 32,
    },
    {
      regex:
        /(won|winner|lottery|prize|jackpot|claim your|free gift|congratulations|reward)/i,
      label: 'Unsolicited prize or lottery lure',
      weight: 30,
    },
    {
      regex: /(otp|password|pin|cvv|login credentials|reset your password)/i,
      label: 'Requests authentication secrets or credentials',
      weight: 22,
    },
  ];

  urgencyPatterns.forEach((p) => {
    if (p.regex.test(fullText)) {
      score += p.weight;
      redFlags.push(p.label);
    }
  });

  // 2. Suspicious Link / Domain Analysis
  const urlRegex =
    /(https?:\/\/[^\s]+|www\.[^\s]+|[a-z0-9-]+\.(xyz|top|tk|ml|ga|cf|gq|click|link|info|buzz|work)[^\s]*)/gi;
  const urls = fullText.match(urlRegex) || [];
  if (urls.length > 0) {
    const suspiciousTld = urls.some((u) =>
      /\.(xyz|top|tk|ml|ga|cf|gq|click|link|buzz|bit\.ly|tinyurl|t\.co)/i.test(
        u
      )
    );
    const lookalikeDomain = urls.some((u) =>
      /(paypa1|amaz0n|hdfc-kyc|sbi-update|apple-verify|micros0ft|g00gle|bank-alert|secure-login)/i.test(
        u
      )
    );

    if (lookalikeDomain) {
      score += 40;
      redFlags.push('Lookalike / typosquatted spoofing domain detected');
    } else if (suspiciousTld) {
      score += 30;
      redFlags.push('Unverified shortened or high-risk domain extension');
    } else {
      score += 10;
    }
  }

  // 3. Sender Spoofing Analysis
  if (type === 'SMS') {
    const isShortCode = /^[A-Z]{2}-[A-Z0-9]{4,6}$/i.test(sender.trim());
    const isLongUnknown = /^\+?\d{10,15}$/.test(sender.replace(/[\s-]/g, ''));
    if (isLongUnknown && (score > 25 || urls.length > 0)) {
      score += 20;
      redFlags.push('Personal mobile number sending institutional links');
    } else if (isShortCode && score < 30) {
      score = Math.max(2, score - 10);
    }
  } else if (type === 'Email') {
    if (
      /(gmail\.com|yahoo\.com|hotmail\.com|outlook\.com)/i.test(sender) &&
      /(bank|support|security|admin|apple|amazon|paypal|irs)/i.test(sender)
    ) {
      score += 35;
      redFlags.push('Brand impersonation using free public email provider');
    }
  }

  // Cap score between 2 and 99
  score = Math.min(99, Math.max(2, score));

  // Safe override if legitimate transactional OTP without links
  if (
    /do not share this otp/i.test(fullText) &&
    urls.length === 0 &&
    score < 45
  ) {
    score = 6;
    redFlags.length = 0;
  }

  let category = 'Safe';
  if (score >= 70) {
    category = 'Phishing';
  } else if (score >= 38) {
    category = 'Spam';
  }

  if (redFlags.length === 0) {
    redFlags.push(
      category === 'Safe'
        ? 'Verified sender pattern & zero malicious links'
        : 'Unusual promotional bulk signature'
    );
  }

  return {
    score,
    category,
    redFlags,
    voiceSummary:
      category === 'Phishing'
        ? `Critical Warning! VoxGuard detected a high-risk ${type} phishing attempt from ${sender}. Do not click any links or share credentials.`
        : category === 'Spam'
        ? `Caution! Suspicious ${type} spam detected from ${sender}. Review carefully before interacting.`
        : `Safe message verified from ${sender}. No threats detected.`,
  };
};

// --- Preset Simulation Scenarios ---
const SIMULATION_PRESETS = [
  {
    id: 'kyc-sms',
    label: 'Bank KYC Phishing SMS',
    type: 'SMS',
    sender: '+91 98204 71920',
    subject: '',
    body: 'URGENT: Your HDFC Bank account & PAN KYC will be blocked in 24 hours. Update immediately via http://hdfc-kyc-verify.xyz/login to avoid suspension.',
  },
  {
    id: 'lottery-email',
    label: 'Fake Prize / Lottery Email',
    type: 'Email',
    sender: 'rewards-claim-center@gmail.com',
    subject: 'CONGRATULATIONS! You Won $2,500,000 International Grant!',
    body: 'Dear Lucky Winner, Your email was selected for our annual prize jackpot. Reply with your full name, phone number, and processing fee details at http://claim-prize-now.top',
  },
  {
    id: 'delivery-otp',
    label: 'Legitimate Delivery OTP',
    type: 'SMS',
    sender: 'AM-AMAZON',
    subject: '',
    body: '482910 is your Amazon delivery OTP for order #402-881920. Share this code only with the delivery associate at your doorstep. Do not share this OTP over phone.',
  },
  {
    id: 'netflix-phish',
    label: 'Streaming Billing Spoof Email',
    type: 'Email',
    sender: 'billing-update@netfIix-support.info',
    subject: 'Action Required: Your membership payment failed',
    body: 'Your account has been suspended due to billing failure. Update your card CVV and password immediately at https://secure-login-billing.click/update',
  },
];

const INITIAL_LOGS = [
  {
    id: 'log-1',
    type: 'SMS',
    sender: '+91 88912 44019',
    subject: '',
    body: 'Dear Customer, your electricity power will be disconnected tonight at 9:30 PM because previous bill was not updated. Call officer or click http://ebill-pay.tk',
    timestamp: '10 mins ago',
    score: 94,
    category: 'Phishing',
    redFlags: [
      'High-pressure urgency or account suspension threat',
      'Unverified shortened or high-risk domain extension',
      'Personal mobile number sending institutional links',
    ],
    voiceSummary:
      'Critical Warning! VoxGuard detected a high-risk SMS phishing attempt from +91 88912 44019. Do not click any links or share credentials.',
  },
  {
    id: 'log-2',
    type: 'Email',
    sender: 'promo@mega-deals-hub.buzz',
    subject: 'Exclusive 90% OFF Luxury Watches - Limited Time!',
    body: 'Congratulations! Claim your free gift voucher today before timer expires at http://mega-deals-hub.buzz/offer',
    timestamp: '1 hour ago',
    score: 58,
    category: 'Spam',
    redFlags: [
      'Unsolicited prize or lottery lure',
      'Unverified shortened or high-risk domain extension',
    ],
    voiceSummary:
      'Caution! Suspicious Email spam detected from promo@mega-deals-hub.buzz. Review carefully before interacting.',
  },
  {
    id: 'log-3',
    type: 'SMS',
    sender: 'VM-ICICIB',
    subject: '',
    body: 'INR 1,450.00 debited from A/c XX4821 on 23-Nov-26 via UPI. Info: Swiggy. If not done by you, call 18001080.',
    timestamp: '3 hours ago',
    score: 6,
    category: 'Safe',
    redFlags: ['Verified sender pattern & zero malicious links'],
    voiceSummary: 'Safe message verified from VM-ICICIB. No threats detected.',
  },
];

export default function App() {
  // --- Auth & User Profile State ---
  const [user, setUserState] = useState(() => loadJson('vox-user', null));
  const setUser = (next) => {
    setUserState(next);
    if (next) localStorage.setItem('vox-user', JSON.stringify(next));
    else localStorage.removeItem('vox-user');
  };
  const [authMode, setAuthMode] = useState('login'); // 'login' | 'signup'
  const [countryCode, setCountryCode] = useState('+91');
  const [phoneInput, setPhoneInput] = useState('');
  const [emailInput, setEmailInput] = useState('');
  const [passwordInput, setPasswordInput] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [authError, setAuthError] = useState('');

  // --- Navigation & App State ---
  const [activeTab, setActiveTab] = useState('home'); // 'home' | 'scanner' | 'history' | 'settings'
  const [autoShield, setAutoShield] = useState(true);
  const [smsPermission, setSmsPermission] = useState(true);
  const [emailSyncPermission, setEmailSyncPermission] = useState(true);

  // --- Threat Logs & Active Alert Banner ---
  const [logs, setLogs] = useState(INITIAL_LOGS);
  const [historyFilter, setHistoryFilter] = useState('ALL'); // 'ALL' | 'Phishing' | 'Spam' | 'Safe'
  const [activeAlert, setActiveAlert] = useState(null);
  const [isSimulatingIncoming, setIsSimulatingIncoming] = useState(false);

  // --- Live Scanner State ---
  const [scanType, setScanType] = useState('SMS');
  const [scanSender, setScanSender] = useState('');
  const [scanSubject, setScanSubject] = useState('');
  const [scanBody, setScanBody] = useState('');
  const [scanResult, setScanResult] = useState(null);

  // --- Voice Alert System State ---
  const [voiceEnabled, setVoiceEnabled] = useState(true);
  const [speechRate, setSpeechRate] = useState(1.0);
  const [speechPitch, setSpeechPitch] = useState(1.0);
  const [voices, setVoices] = useState([]);
  const [selectedVoiceURI, setSelectedVoiceURI] = useState('');
  const [isSpeaking, setIsSpeaking] = useState(false);
  const [voiceBannerText, setVoiceBannerText] = useState('');

  const bannerTimeoutRef = useRef(null);

  // Load Web Speech API voices
  useEffect(() => {
    if (typeof window === 'undefined' || !('speechSynthesis' in window)) return;

    const loadVoices = () => {
      const availableVoices = window.speechSynthesis.getVoices();
      if (availableVoices.length > 0) {
        setVoices(availableVoices);
        const preferred =
          availableVoices.find(
            (v) =>
              v.lang.includes('en') &&
              (v.name.includes('Google') ||
                v.name.includes('Samantha') ||
                v.name.includes('Natural'))
          ) ||
          availableVoices.find((v) => v.lang.includes('en')) ||
          availableVoices[0];
        if (preferred && !selectedVoiceURI) {
          setSelectedVoiceURI(preferred.voiceURI);
        }
      }
    };

    loadVoices();
    window.speechSynthesis.onvoiceschanged = loadVoices;

    return () => {
      window.speechSynthesis.cancel();
    };
  }, [selectedVoiceURI]);

  // Trigger Spoken Voice Alert
  const speakAlert = (text, force = false) => {
    if (!voiceEnabled && !force) return;
    if (typeof window === 'undefined' || !('speechSynthesis' in window)) {
      setVoiceBannerText(text);
      return;
    }

    try {
      window.speechSynthesis.cancel();
      const utterance = new SpeechSynthesisUtterance(text);
      const chosenVoice = voices.find((v) => v.voiceURI === selectedVoiceURI);
      if (chosenVoice) {
        utterance.voice = chosenVoice;
      }
      utterance.rate = speechRate;
      utterance.pitch = speechPitch;
      utterance.volume = 1.0;

      utterance.onstart = () => {
        setIsSpeaking(true);
        setVoiceBannerText(text);
      };
      utterance.onend = () => {
        setIsSpeaking(false);
      };
      utterance.onerror = () => {
        setIsSpeaking(false);
      };

      window.speechSynthesis.speak(utterance);
    } catch (err) {
      setIsSpeaking(false);
    }
  };

  const stopSpeaking = () => {
    if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
      window.speechSynthesis.cancel();
    }
    setIsSpeaking(false);
  };

  // --- Authentication Handlers ---
  const handleAuthSubmit = (e) => {
    e.preventDefault();
    setAuthError('');

    if (!emailInput.trim() || !emailInput.includes('@')) {
      setAuthError('Please enter a valid email address for Email Guard sync.');
      return;
    }
    const cleanPhone = phoneInput.replace(/\D/g, '');
    if (cleanPhone.length < 7) {
      setAuthError('Please enter a valid mobile number for SMS Shield.');
      return;
    }
    if (passwordInput.length < 4) {
      setAuthError('Please enter a password (minimum 4 characters).');
      return;
    }

    setUser({
      name: emailInput.split('@')[0],
      email: emailInput.trim(),
      phone: `${countryCode} ${phoneInput.trim()}`,
      joinedAt: 'Nov 2026',
      verified: true,
    });
  };

  const handleDemoLogin = () => {
    setAuthError('');
    setUser({
      name: 'Aarav Sharma',
      email: 'aarav.sharma@voxguard.io',
      phone: '+91 98765 43210',
      joinedAt: 'Nov 2026',
      verified: true,
    });
  };

  // --- Incoming Message Simulation & Detection ---
  const processIncomingMessage = (preset) => {
    setIsSimulatingIncoming(true);

    setTimeout(() => {
      const analysis = analyzeMessageThreat({
        type: preset.type,
        sender: preset.sender,
        subject: preset.subject,
        body: preset.body,
      });

      const newEntry = {
        id: `log-${Date.now()}`,
        type: preset.type,
        sender: preset.sender,
        subject: preset.subject,
        body: preset.body,
        timestamp: 'Just now',
        ...analysis,
      };

      setLogs((prev) => [newEntry, ...prev]);
      setIsSimulatingIncoming(false);

      if (
        autoShield &&
        (analysis.category === 'Phishing' || analysis.category === 'Spam')
      ) {
        setActiveAlert(newEntry);
        speakAlert(analysis.voiceSummary);

        if (bannerTimeoutRef.current) clearTimeout(bannerTimeoutRef.current);
        bannerTimeoutRef.current = setTimeout(() => {
          setActiveAlert(null);
        }, 12000);
      } else if (analysis.category === 'Safe') {
        setActiveAlert(newEntry);
        if (bannerTimeoutRef.current) clearTimeout(bannerTimeoutRef.current);
        bannerTimeoutRef.current = setTimeout(() => {
          setActiveAlert(null);
        }, 5000);
      }
    }, 650);
  };

  // --- Manual Live Scanner Submit ---
  const handleManualScan = (e) => {
    e.preventDefault();
    if (!scanBody.trim()) return;

    const senderVal =
      scanSender.trim() ||
      (scanType === 'SMS' ? 'Unknown Number' : 'unknown@sender.com');
    const analysis = analyzeMessageThreat({
      type: scanType,
      sender: senderVal,
      subject: scanSubject,
      body: scanBody,
    });

    const newEntry = {
      id: `log-${Date.now()}`,
      type: scanType,
      sender: senderVal,
      subject: scanSubject,
      body: scanBody,
      timestamp: 'Just now',
      ...analysis,
    };

    setScanResult(newEntry);
    setLogs((prev) => [newEntry, ...prev]);

    if (analysis.category === 'Phishing' || analysis.category === 'Spam') {
      setActiveAlert(newEntry);
      speakAlert(analysis.voiceSummary);
    }
  };

  // --- Live Gmail Monitoring ---
  const [clientId, setClientId] = useState(
    () =>
      localStorage.getItem('vox-google-client-id') ||
      import.meta.env.VITE_GOOGLE_CLIENT_ID ||
      DEFAULT_GOOGLE_CLIENT_ID
  );
  const [gmail, setGmail] = useState({
    status: 'disconnected', // 'disconnected' | 'connecting' | 'connected' | 'error'
    email: '',
    error: '',
    lastChecked: null,
  });
  const [announceSafe, setAnnounceSafe] = useState(true);

  const tokenRef = useRef(null); // { accessToken, expiresAt }
  const seenIdsRef = useRef(null); // null until the first poll finishes
  const pollingRef = useRef(false);
  const speakRef = useRef(speakAlert);
  speakRef.current = speakAlert;
  const autoShieldRef = useRef(autoShield);
  autoShieldRef.current = autoShield;
  const announceSafeRef = useRef(announceSafe);
  announceSafeRef.current = announceSafe;

  const showAlert = (entry, ms) => {
    setActiveAlert(entry);
    if (bannerTimeoutRef.current) clearTimeout(bannerTimeoutRef.current);
    bannerTimeoutRef.current = setTimeout(() => setActiveAlert(null), ms);
  };

  const ensureToken = async () => {
    const t = tokenRef.current;
    if (t && t.expiresAt > Date.now()) return t.accessToken;
    tokenRef.current = await requestGmailToken(clientId, {
      silent: true,
      loginHint: user?.email,
    });
    return tokenRef.current.accessToken;
  };

  const pollGmail = async () => {
    if (pollingRef.current || !tokenRef.current) return;
    pollingRef.current = true;
    try {
      const messages = await fetchRecentInbox(await ensureToken());
      const firstRun = seenIdsRef.current === null;
      const seen = seenIdsRef.current || new Set();
      const fresh = messages.filter((m) => !seen.has(m.id)).reverse();
      messages.forEach((m) => seen.add(m.id));
      seenIdsRef.current = seen;

      const entries = fresh.map((m) => {
        const analysis = analyzeMessageThreat({
          type: 'Email',
          sender: m.sender,
          subject: m.subject,
          body: m.body,
        });
        const who = spokenSender(m.sender);
        const subj = m.subject ? ` Subject: ${m.subject}.` : '';
        const voiceSummary =
          analysis.category === 'Phishing'
            ? `Critical warning! Phishing email detected from ${who}.${subj} Do not click any links or share credentials.`
            : analysis.category === 'Spam'
            ? `Caution! Suspicious spam email from ${who}.${subj} Review carefully before opening.`
            : `New email from ${who}.${subj} VoxGuard checked it and it looks safe.`;
        return {
          id: `gmail-${m.id}`,
          type: 'Email',
          sender: m.sender,
          subject: m.subject,
          body: m.body,
          timestamp: new Date(m.date).toLocaleTimeString([], {
            hour: '2-digit',
            minute: '2-digit',
          }),
          ...analysis,
          voiceSummary,
        };
      });

      if (entries.length) {
        setLogs((prev) => [...entries.slice().reverse(), ...prev]);
        // The first poll only loads what's already in the inbox; it never speaks.
        if (!firstRun && autoShieldRef.current) {
          const worst =
            entries.find((e) => e.category === 'Phishing') ||
            entries.find((e) => e.category === 'Spam') ||
            entries[entries.length - 1];
          if (worst.category !== 'Safe' || announceSafeRef.current) {
            speakRef.current(worst.voiceSummary);
            showAlert(worst, worst.category === 'Safe' ? 6000 : 12000);
          }
        }
      }
      setGmail((g) => ({ ...g, status: 'connected', error: '', lastChecked: new Date() }));
    } catch (err) {
      if (err.code === 401) tokenRef.current = null;
      setGmail((g) => ({
        ...g,
        status: tokenRef.current ? g.status : 'error',
        error: err.message,
      }));
    } finally {
      pollingRef.current = false;
    }
  };

  const connectGmail = async () => {
    const id = clientId
      .replace(/[\s"'<>]/g, '')
      .replace(/^[a-z][a-z0-9+.-]*:\/\//i, '')
      .replace(/\/.*$/, '');
    if (!id) {
      setGmail((g) => ({
        ...g,
        status: 'error',
        error: 'Paste your Google OAuth Client ID first (see the steps below).',
      }));
      return;
    }
    if (!/^\d+-[a-z0-9]+\.apps\.googleusercontent\.com$/.test(id)) {
      setGmail((g) => ({
        ...g,
        status: 'error',
        error:
          'That does not look like a Client ID. It must look like 123456789-abcdef.apps.googleusercontent.com (not the Client secret or project ID). Use the copy icon in Google Cloud and paste it.',
      }));
      return;
    }
    setClientId(id);
    localStorage.setItem('vox-google-client-id', id);
    setGmail((g) => ({ ...g, status: 'connecting', error: '' }));
    try {
      tokenRef.current = await requestGmailToken(id, { loginHint: user?.email });
      const profile = await getGmailProfile(tokenRef.current.accessToken);
      seenIdsRef.current = null;
      setGmail({
        status: 'connected',
        email: profile.emailAddress,
        error: '',
        lastChecked: null,
      });
      speakAlert(
        `Gmail connected for ${profile.emailAddress}. VoxGuard will now speak alerts for new emails.`,
        true
      );
      pollGmail();
    } catch (err) {
      tokenRef.current = null;
      setGmail({ status: 'error', email: '', error: err.message, lastChecked: null });
    }
  };

  const disconnectGmail = () => {
    revokeGmailToken(tokenRef.current?.accessToken);
    tokenRef.current = null;
    seenIdsRef.current = null;
    setGmail({ status: 'disconnected', email: '', error: '', lastChecked: null });
  };

  // Poll while connected and the email-sync toggle is on; also re-check when the app returns to the foreground.
  useEffect(() => {
    if (gmail.status !== 'connected' || !emailSyncPermission) return;
    const timer = setInterval(pollGmail, POLL_INTERVAL_MS);
    const onVisible = () => {
      if (document.visibilityState === 'visible') pollGmail();
    };
    document.addEventListener('visibilitychange', onVisible);
    return () => {
      clearInterval(timer);
      document.removeEventListener('visibilitychange', onVisible);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [gmail.status, emailSyncPermission]);

  // Mobile browsers block speech until the user has touched the page once.
  useEffect(() => {
    const unlock = () => {
      if ('speechSynthesis' in window) {
        const u = new SpeechSynthesisUtterance(' ');
        u.volume = 0;
        window.speechSynthesis.speak(u);
      }
    };
    window.addEventListener('pointerdown', unlock, { once: true });
    return () => window.removeEventListener('pointerdown', unlock);
  }, []);

  // Stats computation
  const phishingCount = logs.filter((l) => l.category === 'Phishing').length;
  const spamCount = logs.filter((l) => l.category === 'Spam').length;
  const safeCount = logs.filter((l) => l.category === 'Safe').length;

  const filteredLogs = logs.filter((item) => {
    if (historyFilter === 'ALL') return true;
    return item.category === historyFilter;
  });

  // Helper badge styling
  const getCategoryStyle = (category) => {
    switch (category) {
      case 'Phishing':
        return {
          bg: 'bg-rose-500/15',
          border: 'border-rose-500/40',
          text: 'text-rose-400',
          badge: 'bg-rose-600 text-white',
          icon: ShieldAlert,
        };
      case 'Spam':
        return {
          bg: 'bg-amber-500/15',
          border: 'border-amber-500/40',
          text: 'text-amber-400',
          badge: 'bg-amber-500 text-slate-950',
          icon: AlertTriangle,
        };
      default:
        return {
          bg: 'bg-emerald-500/15',
          border: 'border-emerald-500/40',
          text: 'text-emerald-400',
          badge: 'bg-emerald-600 text-white',
          icon: ShieldCheck,
        };
    }
  };

  // ============================================================================
  // RENDER: AUTHENTICATION SCREEN (Email + Phone Credentials)
  // ============================================================================
  if (!user) {
    return (
      <div className="min-h-screen bg-slate-950 text-slate-100 flex items-center justify-center sm:p-4 font-sans selection:bg-emerald-500/30">
        {/* Mobile Frame Container */}
        <div className="w-full max-w-[430px] min-h-screen sm:min-h-[820px] sm:max-h-[880px] bg-slate-900 sm:rounded-[2.5rem] sm:border-[6px] sm:border-slate-800 shadow-2xl overflow-y-auto flex flex-col justify-between p-6 relative">
          {/* Top Decorative Glow */}
          <div className="absolute -top-24 -left-24 w-64 h-64 bg-emerald-500/10 rounded-full blur-3xl pointer-events-none" />
          <div className="absolute top-32 -right-20 w-56 h-56 bg-cyan-500/10 rounded-full blur-3xl pointer-events-none" />

          <div>
            {/* Brand Header */}
            <div className="flex flex-col items-center text-center mt-4 mb-6">
              <div className="w-16 h-16 rounded-2xl bg-gradient-to-br from-emerald-500 to-teal-700 flex items-center justify-center shadow-lg shadow-emerald-500/25 mb-3 relative">
                <Shield className="w-9 h-9 text-white" />
                <span className="absolute -bottom-1 -right-1 w-6 h-6 rounded-full bg-slate-900 border-2 border-emerald-400 flex items-center justify-center">
                  <Volume2 className="w-3.5 h-3.5 text-emerald-400" />
                </span>
              </div>
              <h1 className="text-2xl font-bold tracking-tight text-white">
                VoxGuard AI
              </h1>
              <p className="text-xs text-slate-400 mt-1 max-w-[270px]">
                Real-Time Email & SMS Phishing Shield with Instant Spoken Voice
                Alerts
              </p>
            </div>

            {/* Login / Sign Up Switcher */}
            <div className="grid grid-cols-2 bg-slate-950/80 p-1 rounded-xl border border-slate-800 mb-5">
              <button
                type="button"
                onClick={() => {
                  setAuthMode('login');
                  setAuthError('');
                }}
                className={`py-2 text-sm font-semibold rounded-lg transition-all ${
                  authMode === 'login'
                    ? 'bg-emerald-600 text-white shadow'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Sign In
              </button>
              <button
                type="button"
                onClick={() => {
                  setAuthMode('signup');
                  setAuthError('');
                }}
                className={`py-2 text-sm font-semibold rounded-lg transition-all ${
                  authMode === 'signup'
                    ? 'bg-emerald-600 text-white shadow'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Create Account
              </button>
            </div>

            {/* Dual Credential Form (Email + Phone Number) */}
            <form onSubmit={handleAuthSubmit} className="space-y-4">
              {/* Email Input */}
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Protected Email Address
                </label>
                <div className="relative">
                  <Mail className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                  <input
                    type="email"
                    value={emailInput}
                    onChange={(e) => setEmailInput(e.target.value)}
                    placeholder="you@example.com"
                    className="w-full bg-slate-950/90 border border-slate-800 focus:border-emerald-500 rounded-xl py-3 pl-10 pr-4 text-sm text-white placeholder-slate-500 outline-none transition-colors"
                  />
                </div>
              </div>

              {/* Phone Number Input with Country Code */}
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Protected Mobile Number (SMS Shield)
                </label>
                <div className="flex gap-2">
                  <select
                    value={countryCode}
                    onChange={(e) => setCountryCode(e.target.value)}
                    aria-label="Country Code"
                    className="bg-slate-950/90 border border-slate-800 focus:border-emerald-500 rounded-xl px-2.5 py-3 text-sm text-white outline-none"
                  >
                    <option value="+91">🇮🇳 +91</option>
                    <option value="+1">🇺🇸 +1</option>
                    <option value="+44">🇬🇧 +44</option>
                    <option value="+971">🇦🇪 +971</option>
                    <option value="+65">🇸🇬 +65</option>
                  </select>
                  <div className="relative flex-1">
                    <Phone className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                    <input
                      type="tel"
                      value={phoneInput}
                      onChange={(e) => setPhoneInput(e.target.value)}
                      placeholder="98765 43210"
                      className="w-full bg-slate-950/90 border border-slate-800 focus:border-emerald-500 rounded-xl py-3 pl-10 pr-4 text-sm text-white placeholder-slate-500 outline-none transition-colors"
                    />
                  </div>
                </div>
              </div>

              {/* Password Input */}
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Security Passcode
                </label>
                <div className="relative">
                  <Lock className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                  <input
                    type={showPassword ? 'text' : 'password'}
                    value={passwordInput}
                    onChange={(e) => setPasswordInput(e.target.value)}
                    placeholder="••••••••"
                    className="w-full bg-slate-950/90 border border-slate-800 focus:border-emerald-500 rounded-xl py-3 pl-10 pr-10 text-sm text-white placeholder-slate-500 outline-none transition-colors"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword(!showPassword)}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200 p-1"
                  >
                    {showPassword ? (
                      <EyeOff className="w-4 h-4" />
                    ) : (
                      <Eye className="w-4 h-4" />
                    )}
                  </button>
                </div>
              </div>

              {authError && (
                <div className="p-3 rounded-xl bg-rose-500/15 border border-rose-500/40 text-rose-300 text-xs flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                  <span>{authError}</span>
                </div>
              )}

              <button
                type="submit"
                className="w-full py-3.5 rounded-xl bg-gradient-to-r from-emerald-500 to-teal-600 hover:from-emerald-400 hover:to-teal-500 text-slate-950 font-bold text-sm shadow-lg shadow-emerald-500/20 transition-all active:scale-[0.99]"
              >
                {authMode === 'login'
                  ? 'Activate VoxGuard Protection'
                  : 'Link Credentials & Start Shield'}
              </button>
            </form>

            {/* Divider */}
            <div className="relative my-5">
              <div className="absolute inset-0 flex items-center">
                <div className="w-full border-t border-slate-800" />
              </div>
              <div className="relative flex justify-center text-xs">
                <span className="bg-slate-900 px-3 text-slate-500">
                  Quick Prototype Access
                </span>
              </div>
            </div>

            {/* Instant Demo Button */}
            <button
              type="button"
              onClick={handleDemoLogin}
              className="w-full py-3 rounded-xl bg-slate-800/90 hover:bg-slate-800 border border-slate-700 text-emerald-400 font-semibold text-sm flex items-center justify-center gap-2 transition-all"
            >
              <Sparkles className="w-4 h-4" />
              <span>Demo Instant Login (Pre-Linked)</span>
            </button>
          </div>

          {/* Footer Security Badge */}
          <div className="mt-6 pt-4 border-t border-slate-800/80 text-center">
            <p className="text-[11px] text-slate-500 flex items-center justify-center gap-1.5">
              <Lock className="w-3 h-3 text-emerald-500" />
              <span>
                On-Device AI Heuristics • Zero Plaintext Cloud Storage
              </span>
            </p>
          </div>
        </div>
      </div>
    );
  }

  // ============================================================================
  // RENDER: MAIN MOBILE APPLICATION SHELL
  // ============================================================================
  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex items-center justify-center sm:p-4 font-sans selection:bg-emerald-500/30">
      {/* Mobile Device Container */}
      <div className="w-full max-w-[430px] h-screen sm:h-[840px] bg-slate-900 sm:rounded-[2.5rem] sm:border-[6px] sm:border-slate-800 shadow-2xl flex flex-col overflow-hidden relative">
        {/* Top Mobile App Header */}
        <header className="px-5 pt-4 pb-3 bg-slate-900/95 backdrop-blur-md border-b border-slate-800/80 flex items-center justify-between shrink-0 z-20">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-xl bg-gradient-to-br from-emerald-500 to-teal-700 flex items-center justify-center shadow-md shadow-emerald-500/20">
              <Shield className="w-5 h-5 text-white" />
            </div>
            <div>
              <div className="flex items-center gap-1.5">
                <h1 className="font-bold text-base tracking-tight text-white">
                  VoxGuard
                </h1>
                <span
                  className={`text-[10px] font-bold px-1.5 py-0.5 rounded-full uppercase ${
                    autoShield
                      ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30'
                      : 'bg-slate-800 text-slate-400'
                  }`}
                >
                  {autoShield ? 'LIVE' : 'PAUSED'}
                </span>
              </div>
              <p className="text-[11px] text-slate-400 truncate max-w-[180px]">
                {user.phone}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {/* Quick Voice Mute/Unmute Toggle */}
            <button
              type="button"
              onClick={() => {
                if (isSpeaking) stopSpeaking();
                setVoiceEnabled(!voiceEnabled);
              }}
              title={
                voiceEnabled ? 'Voice Alerts Enabled' : 'Voice Alerts Muted'
              }
              className={`p-2 rounded-xl border transition-colors ${
                voiceEnabled
                  ? 'bg-emerald-500/15 border-emerald-500/30 text-emerald-400'
                  : 'bg-slate-800 border-slate-700 text-slate-400'
              }`}
            >
              {voiceEnabled ? (
                <Volume2 className="w-4 h-4" />
              ) : (
                <VolumeX className="w-4 h-4" />
              )}
            </button>

            <button
              type="button"
              onClick={() => setActiveTab('history')}
              className="p-2 rounded-xl bg-slate-800/80 border border-slate-700/80 text-slate-300 relative"
            >
              <Bell className="w-4 h-4" />
              {phishingCount > 0 && (
                <span className="absolute -top-1 -right-1 w-4 h-4 rounded-full bg-rose-600 text-[10px] font-bold text-white flex items-center justify-center">
                  {phishingCount}
                </span>
              )}
            </button>
          </div>
        </header>

        {/* Pulsing Real-Time Voice Alert Banner (Appears on Threat Detection) */}
        {activeAlert && (
          <div
            className={`mx-4 mt-3 p-3.5 rounded-2xl border shadow-xl z-30 transition-all animate-pulse ${
              activeAlert.category === 'Phishing'
                ? 'bg-rose-950/95 border-rose-500 text-rose-100 shadow-rose-950/60'
                : activeAlert.category === 'Spam'
                ? 'bg-amber-950/95 border-amber-500 text-amber-100'
                : 'bg-emerald-950/95 border-emerald-500 text-emerald-100'
            }`}
          >
            <div className="flex items-start justify-between gap-2">
              <div className="flex items-start gap-2.5">
                {activeAlert.category === 'Phishing' ? (
                  <ShieldAlert className="w-5 h-5 text-rose-400 shrink-0 mt-0.5" />
                ) : activeAlert.category === 'Spam' ? (
                  <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
                ) : (
                  <ShieldCheck className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" />
                )}
                <div>
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-extrabold uppercase tracking-wider">
                      {activeAlert.category === 'Phishing'
                        ? 'VOICE ALERT: PHISHING BLOCKED'
                        : activeAlert.category === 'Spam'
                        ? 'VOICE ALERT: SPAM DETECTED'
                        : 'VERIFIED SAFE MESSAGE'}
                    </span>
                    <span className="text-[10px] px-1.5 py-0.5 rounded bg-black/40 font-mono">
                      Risk {activeAlert.score}%
                    </span>
                  </div>
                  <p className="text-xs mt-1 leading-relaxed opacity-95">
                    {activeAlert.voiceSummary}
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => {
                  stopSpeaking();
                  setActiveAlert(null);
                }}
                className="text-xs opacity-75 hover:opacity-100 p-1"
              >
                <XCircle className="w-4 h-4" />
              </button>
            </div>

            <div className="mt-2.5 flex items-center gap-2">
              <button
                type="button"
                onClick={() => speakAlert(activeAlert.voiceSummary, true)}
                className="text-[11px] font-semibold px-2.5 py-1 rounded-lg bg-white/15 hover:bg-white/25 flex items-center gap-1"
              >
                <Volume2 className="w-3.5 h-3.5" />
                <span>Replay Voice</span>
              </button>
              {isSpeaking && (
                <button
                  type="button"
                  onClick={stopSpeaking}
                  className="text-[11px] font-semibold px-2.5 py-1 rounded-lg bg-black/40 hover:bg-black/60 flex items-center gap-1"
                >
                  <Square className="w-3 h-3" />
                  <span>Stop Audio</span>
                </button>
              )}
            </div>
          </div>
        )}

        {/* Scrollable Content Viewport */}
        <main className="flex-1 overflow-y-auto px-4 py-4 space-y-4">
          {/* ================================================================
              TAB 1: DASHBOARD / HOME
          ================================================================ */}
          {activeTab === 'home' && (
            <>
              {/* Auto-Shield Status Hero Card */}
              <div
                className={`p-4 rounded-2xl border transition-all ${
                  autoShield
                    ? 'bg-gradient-to-br from-emerald-950/70 via-slate-900 to-slate-900 border-emerald-500/40'
                    : 'bg-slate-800/50 border-slate-700'
                }`}
              >
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-3">
                    <div
                      className={`w-12 h-12 rounded-2xl flex items-center justify-center relative ${
                        autoShield
                          ? 'bg-emerald-500/20 text-emerald-400'
                          : 'bg-slate-800 text-slate-500'
                      }`}
                    >
                      <Radio
                        className={`w-6 h-6 ${
                          autoShield ? 'animate-pulse' : ''
                        }`}
                      />
                    </div>
                    <div>
                      <h2 className="font-bold text-base text-white">
                        {autoShield
                          ? 'Auto-Shield Active'
                          : 'Auto-Shield Paused'}
                      </h2>
                      <p className="text-xs text-slate-400">
                        {autoShield
                          ? 'Monitoring incoming SMS & Emails automatically'
                          : 'Enable switch for real-time voice protection'}
                      </p>
                    </div>
                  </div>

                  {/* Toggle Switch */}
                  <button
                    type="button"
                    role="switch"
                    aria-checked={autoShield}
                    onClick={() => setAutoShield(!autoShield)}
                    className={`w-13 h-7 rounded-full p-1 transition-colors flex items-center ${
                      autoShield
                        ? 'bg-emerald-500 justify-end'
                        : 'bg-slate-700 justify-start'
                    }`}
                  >
                    <span className="w-5 h-5 rounded-full bg-white shadow-md block" />
                  </button>
                </div>

                {/* Linked Channels Status Pills */}
                <div className="grid grid-cols-2 gap-2 mt-4 pt-3 border-t border-slate-800/80">
                  <div className="bg-slate-950/60 px-3 py-2 rounded-xl border border-slate-800/80 flex items-center gap-2">
                    <MessageSquare className="w-4 h-4 text-emerald-400 shrink-0" />
                    <div className="min-w-0">
                      <p className="text-[10px] text-slate-400 uppercase font-semibold">
                        SMS Monitor
                      </p>
                      <p className="text-xs text-slate-200 truncate">
                        {user.phone}
                      </p>
                    </div>
                  </div>
                  <div className="bg-slate-950/60 px-3 py-2 rounded-xl border border-slate-800/80 flex items-center gap-2">
                    <Mail className="w-4 h-4 text-cyan-400 shrink-0" />
                    <div className="min-w-0">
                      <p className="text-[10px] text-slate-400 uppercase font-semibold">
                        Email Guard
                      </p>
                      <p className="text-xs text-slate-200 truncate">
                        {user.email}
                      </p>
                    </div>
                  </div>
                </div>
              </div>

              {/* Threat Overview Metrics */}
              <div className="grid grid-cols-3 gap-2.5">
                <div className="bg-rose-500/10 border border-rose-500/30 rounded-2xl p-3 text-center">
                  <p className="text-xl font-extrabold text-rose-400">
                    {phishingCount}
                  </p>
                  <p className="text-[11px] font-medium text-rose-200/80 mt-0.5">
                    Phishing Blocked
                  </p>
                </div>
                <div className="bg-amber-500/10 border border-amber-500/30 rounded-2xl p-3 text-center">
                  <p className="text-xl font-extrabold text-amber-400">
                    {spamCount}
                  </p>
                  <p className="text-[11px] font-medium text-amber-200/80 mt-0.5">
                    Spam Flagged
                  </p>
                </div>
                <div className="bg-emerald-500/10 border border-emerald-500/30 rounded-2xl p-3 text-center">
                  <p className="text-xl font-extrabold text-emerald-400">
                    {safeCount}
                  </p>
                  <p className="text-[11px] font-medium text-emerald-200/80 mt-0.5">
                    Verified Safe
                  </p>
                </div>
              </div>

              {/* Simulate Incoming Message Section (Auto-Detection Demo) */}
              <div className="bg-slate-800/40 border border-slate-800 rounded-2xl p-4">
                <div className="flex items-center justify-between mb-2">
                  <div>
                    <h3 className="text-sm font-bold text-white flex items-center gap-1.5">
                      <Sparkles className="w-4 h-4 text-emerald-400" />
                      <span>Simulate Incoming SMS / Email</span>
                    </h3>
                    <p className="text-[11px] text-slate-400">
                      Tap a scenario to test automatic background detection &
                      voice alerts
                    </p>
                  </div>
                  {isSimulatingIncoming && (
                    <RefreshCw className="w-4 h-4 text-emerald-400 animate-spin" />
                  )}
                </div>

                <div className="grid grid-cols-1 gap-2 mt-3">
                  {SIMULATION_PRESETS.map((preset) => (
                    <button
                      key={preset.id}
                      type="button"
                      disabled={isSimulatingIncoming}
                      onClick={() => processIncomingMessage(preset)}
                      className="w-full text-left p-3 rounded-xl bg-slate-900/90 hover:bg-slate-950 border border-slate-800 hover:border-emerald-500/40 transition-all flex items-center justify-between group"
                    >
                      <div className="flex items-center gap-2.5 min-w-0">
                        <span
                          className={`p-2 rounded-lg shrink-0 ${
                            preset.type === 'SMS'
                              ? 'bg-indigo-500/15 text-indigo-400'
                              : 'bg-cyan-500/15 text-cyan-400'
                          }`}
                        >
                          {preset.type === 'SMS' ? (
                            <MessageSquare className="w-4 h-4" />
                          ) : (
                            <Mail className="w-4 h-4" />
                          )}
                        </span>
                        <div className="min-w-0">
                          <p className="text-xs font-semibold text-slate-100 group-hover:text-emerald-300 transition-colors">
                            {preset.label}
                          </p>
                          <p className="text-[11px] text-slate-400 truncate">
                            {preset.sender}
                          </p>
                        </div>
                      </div>
                      <span className="text-[11px] font-semibold text-emerald-400 bg-emerald-500/10 px-2.5 py-1 rounded-lg shrink-0">
                        Receive
                      </span>
                    </button>
                  ))}
                </div>
              </div>

              {/* Recent Detections Preview */}
              <div>
                <div className="flex items-center justify-between mb-2">
                  <h3 className="text-sm font-bold text-white">
                    Recent Guard Activity
                  </h3>
                  <button
                    type="button"
                    onClick={() => setActiveTab('history')}
                    className="text-xs text-emerald-400 hover:underline flex items-center gap-0.5"
                  >
                    <span>View All</span>
                    <ChevronRight className="w-3.5 h-3.5" />
                  </button>
                </div>

                <div className="space-y-2.5">
                  {logs.slice(0, 3).map((item) => {
                    const style = getCategoryStyle(item.category);
                    const IconComp = style.icon;
                    return (
                      <div
                        key={item.id}
                        className={`p-3.5 rounded-2xl border ${style.bg} ${style.border}`}
                      >
                        <div className="flex items-center justify-between">
                          <div className="flex items-center gap-2">
                            <IconComp className={`w-4 h-4 ${style.text}`} />
                            <span className="text-xs font-bold text-white">
                              {item.sender}
                            </span>
                            <span className="text-[10px] px-1.5 py-0.5 rounded bg-slate-900/80 text-slate-300">
                              {item.type}
                            </span>
                          </div>
                          <span
                            className={`text-[10px] font-bold px-2 py-0.5 rounded-full ${style.badge}`}
                          >
                            {item.category} • {item.score}%
                          </span>
                        </div>
                        <p className="text-xs text-slate-300 mt-1.5 line-clamp-2">
                          {item.body}
                        </p>
                        <div className="flex items-center justify-between mt-2 pt-2 border-t border-white/10">
                          <span className="text-[10px] text-slate-400">
                            {item.timestamp}
                          </span>
                          <button
                            type="button"
                            onClick={() => speakAlert(item.voiceSummary, true)}
                            className="text-[11px] font-medium text-slate-200 hover:text-white flex items-center gap-1"
                          >
                            <Volume2 className="w-3.5 h-3.5 text-emerald-400" />
                            <span>Voice Summary</span>
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            </>
          )}

          {/* ================================================================
              TAB 2: LIVE SCANNER (Custom SMS or Email Inspection)
          ================================================================ */}
          {activeTab === 'scanner' && (
            <div className="space-y-4">
              <div>
                <h2 className="text-lg font-bold text-white">
                  AI Threat Scanner
                </h2>
                <p className="text-xs text-slate-400">
                  Paste any suspicious SMS or Email to inspect links, spoofing,
                  and trigger voice verification.
                </p>
              </div>

              <form
                onSubmit={handleManualScan}
                className="bg-slate-800/40 border border-slate-800 rounded-2xl p-4 space-y-3.5"
              >
                {/* Channel Selector */}
                <div className="grid grid-cols-2 bg-slate-950 p-1 rounded-xl border border-slate-800">
                  <button
                    type="button"
                    onClick={() => setScanType('SMS')}
                    className={`py-2 text-xs font-bold rounded-lg flex items-center justify-center gap-1.5 transition-all ${
                      scanType === 'SMS'
                        ? 'bg-emerald-600 text-white'
                        : 'text-slate-400'
                    }`}
                  >
                    <MessageSquare className="w-3.5 h-3.5" />
                    <span>SMS Message</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setScanType('Email')}
                    className={`py-2 text-xs font-bold rounded-lg flex items-center justify-center gap-1.5 transition-all ${
                      scanType === 'Email'
                        ? 'bg-emerald-600 text-white'
                        : 'text-slate-400'
                    }`}
                  >
                    <Mail className="w-3.5 h-3.5" />
                    <span>Email Message</span>
                  </button>
                </div>

                {/* Sender Input */}
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    {scanType === 'SMS'
                      ? 'Sender Number / Header'
                      : 'Sender Email Address'}
                  </label>
                  <input
                    type="text"
                    value={scanSender}
                    onChange={(e) => setScanSender(e.target.value)}
                    placeholder={
                      scanType === 'SMS'
                        ? 'e.g. +91 99887 76655 or AX-BANK'
                        : 'e.g. alert@bank-verify.xyz'
                    }
                    className="w-full bg-slate-950 border border-slate-800 focus:border-emerald-500 rounded-xl px-3.5 py-2.5 text-xs text-white placeholder-slate-500 outline-none"
                  />
                </div>

                {/* Subject Input (Email only) */}
                {scanType === 'Email' && (
                  <div>
                    <label className="block text-xs font-medium text-slate-300 mb-1">
                      Email Subject
                    </label>
                    <input
                      type="text"
                      value={scanSubject}
                      onChange={(e) => setScanSubject(e.target.value)}
                      placeholder="e.g. Urgent: Verify your account within 24 hours"
                      className="w-full bg-slate-950 border border-slate-800 focus:border-emerald-500 rounded-xl px-3.5 py-2.5 text-xs text-white placeholder-slate-500 outline-none"
                    />
                  </div>
                )}

                {/* Message Body */}
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    Message Content
                  </label>
                  <textarea
                    rows={4}
                    value={scanBody}
                    onChange={(e) => setScanBody(e.target.value)}
                    placeholder="Paste the SMS or Email body text here..."
                    className="w-full bg-slate-950 border border-slate-800 focus:border-emerald-500 rounded-xl p-3 text-xs text-white placeholder-slate-500 outline-none resize-none"
                  />
                </div>

                <div className="flex gap-2">
                  <button
                    type="submit"
                    className="flex-1 py-3 rounded-xl bg-gradient-to-r from-emerald-500 to-teal-600 text-slate-950 font-bold text-xs flex items-center justify-center gap-2 shadow-lg shadow-emerald-500/20"
                  >
                    <Scan className="w-4 h-4" />
                    <span>Analyze Threat & Alert</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setScanSender('');
                      setScanSubject('');
                      setScanBody('');
                      setScanResult(null);
                    }}
                    className="px-3.5 py-3 rounded-xl bg-slate-800 text-slate-300 text-xs font-semibold"
                  >
                    Clear
                  </button>
                </div>
              </form>

              {/* Detailed Scan Result Report */}
              {scanResult && (
                <div
                  className={`p-4 rounded-2xl border ${
                    getCategoryStyle(scanResult.category).bg
                  } ${getCategoryStyle(scanResult.category).border}`}
                >
                  <div className="flex items-center justify-between mb-3">
                    <div className="flex items-center gap-2">
                      <span
                        className={`text-xs font-extrabold px-2.5 py-1 rounded-full ${
                          getCategoryStyle(scanResult.category).badge
                        }`}
                      >
                        {scanResult.category.toUpperCase()}
                      </span>
                      <span className="text-xs font-semibold text-slate-300">
                        {scanResult.type}
                      </span>
                    </div>
                    <div className="text-right">
                      <span className="text-xs text-slate-400">
                        Risk Score:{' '}
                      </span>
                      <span
                        className={`text-base font-extrabold ${
                          getCategoryStyle(scanResult.category).text
                        }`}
                      >
                        {scanResult.score}%
                      </span>
                    </div>
                  </div>

                  {/* Risk Progress Bar */}
                  <div className="w-full h-2 bg-slate-950 rounded-full overflow-hidden mb-3">
                    <div
                      className={`h-full transition-all duration-500 ${
                        scanResult.category === 'Phishing'
                          ? 'bg-rose-500'
                          : scanResult.category === 'Spam'
                          ? 'bg-amber-500'
                          : 'bg-emerald-500'
                      }`}
                      style={{ width: `${scanResult.score}%` }}
                    />
                  </div>

                  <p className="text-xs font-semibold text-white mb-1.5">
                    Forensic Indicators:
                  </p>
                  <ul className="space-y-1 mb-3">
                    {scanResult.redFlags.map((flag, idx) => (
                      <li
                        key={idx}
                        className="text-xs text-slate-200 flex items-start gap-2"
                      >
                        <span className="mt-1 w-1.5 h-1.5 rounded-full bg-current shrink-0" />
                        <span>{flag}</span>
                      </li>
                    ))}
                  </ul>

                  <button
                    type="button"
                    onClick={() => speakAlert(scanResult.voiceSummary, true)}
                    className="w-full py-2.5 rounded-xl bg-slate-950/80 hover:bg-slate-950 border border-white/10 text-xs font-semibold text-white flex items-center justify-center gap-2"
                  >
                    <Volume2 className="w-4 h-4 text-emerald-400" />
                    <span>Speak Diagnostic Alert</span>
                  </button>
                </div>
              )}
            </div>
          )}

          {/* ================================================================
              TAB 3: THREAT LOG & HISTORY
          ================================================================ */}
          {activeTab === 'history' && (
            <div className="space-y-4">
              <div>
                <h2 className="text-lg font-bold text-white">
                  Detection History
                </h2>
                <p className="text-xs text-slate-400">
                  Complete audit trail of scanned SMS & Emails with voice
                  playback.
                </p>
              </div>

              {/* Filter Pills */}
              <div className="flex gap-1.5 overflow-x-auto pb-1">
                {['ALL', 'Phishing', 'Spam', 'Safe'].map((tab) => (
                  <button
                    key={tab}
                    type="button"
                    onClick={() => setHistoryFilter(tab)}
                    className={`px-3.5 py-1.5 rounded-full text-xs font-semibold transition-all shrink-0 ${
                      historyFilter === tab
                        ? 'bg-emerald-500 text-slate-950'
                        : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
                    }`}
                  >
                    {tab === 'ALL' ? `All (${logs.length})` : tab}
                  </button>
                ))}
              </div>

              {/* Log Items */}
              <div className="space-y-3">
                {filteredLogs.map((item) => {
                  const style = getCategoryStyle(item.category);
                  const IconComp = style.icon;
                  return (
                    <div
                      key={item.id}
                      className={`p-4 rounded-2xl border ${style.bg} ${style.border} space-y-2`}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="flex items-center gap-2 min-w-0">
                          <IconComp
                            className={`w-4 h-4 shrink-0 ${style.text}`}
                          />
                          <div className="min-w-0">
                            <p className="text-xs font-bold text-white truncate">
                              {item.sender}
                            </p>
                            <p className="text-[10px] text-slate-400">
                              {item.type} • {item.timestamp}
                            </p>
                          </div>
                        </div>
                        <span
                          className={`text-[10px] font-bold px-2 py-0.5 rounded-full shrink-0 ${style.badge}`}
                        >
                          {item.category} {item.score}%
                        </span>
                      </div>

                      {item.subject && (
                        <p className="text-xs font-semibold text-slate-200">
                          {item.subject}
                        </p>
                      )}
                      <p className="text-xs text-slate-300 leading-relaxed">
                        {item.body}
                      </p>

                      <div className="flex flex-wrap gap-1 pt-1">
                        {item.redFlags.map((rf, i) => (
                          <span
                            key={i}
                            className="text-[10px] px-2 py-0.5 rounded bg-slate-950/70 text-slate-300 border border-white/5"
                          >
                            {rf}
                          </span>
                        ))}
                      </div>

                      <div className="pt-2 border-t border-white/10 flex items-center justify-between">
                        <button
                          type="button"
                          onClick={() => speakAlert(item.voiceSummary, true)}
                          className="text-xs font-semibold text-emerald-400 hover:text-emerald-300 flex items-center gap-1.5"
                        >
                          <Play className="w-3.5 h-3.5" />
                          <span>Replay Voice Alert</span>
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {/* ================================================================
              TAB 4: SETTINGS, VOICE ENGINE & ACCOUNT
          ================================================================ */}
          {activeTab === 'settings' && (
            <div className="space-y-4">
              <div>
                <h2 className="text-lg font-bold text-white">
                  Guard & Voice Settings
                </h2>
                <p className="text-xs text-slate-400">
                  Manage linked credentials, background permissions, and spoken
                  alert voice.
                </p>
              </div>

              {/* Linked Account Profile Card */}
              <div className="bg-slate-800/50 border border-slate-700/80 rounded-2xl p-4 space-y-3">
                <div className="flex items-center gap-3">
                  <div className="w-12 h-12 rounded-2xl bg-emerald-500/20 border border-emerald-500/40 flex items-center justify-center text-emerald-400 font-bold text-lg uppercase">
                    {user.name.slice(0, 2)}
                  </div>
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5">
                      <h3 className="font-bold text-sm text-white capitalize truncate">
                        {user.name}
                      </h3>
                      <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                    </div>
                    <p className="text-xs text-slate-400">
                      VoxGuard Pro Shield Active
                    </p>
                  </div>
                </div>

                <div className="space-y-2 pt-2 border-t border-slate-700/70 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="text-slate-400 flex items-center gap-1.5">
                      <Mail className="w-3.5 h-3.5 text-cyan-400" />
                      <span>Linked Email</span>
                    </span>
                    <span className="text-slate-100 font-medium">
                      {user.email}
                    </span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-slate-400 flex items-center gap-1.5">
                      <Phone className="w-3.5 h-3.5 text-emerald-400" />
                      <span>Linked Mobile</span>
                    </span>
                    <span className="text-slate-100 font-medium">
                      {user.phone}
                    </span>
                  </div>
                </div>
              </div>

              {/* Live Gmail Connection */}
              <div className="bg-slate-800/40 border border-cyan-500/30 rounded-2xl p-4 space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400 flex items-center gap-1.5">
                    <Mail className="w-3.5 h-3.5 text-cyan-400" />
                    <span>Live Gmail Connection</span>
                  </h3>
                  <span
                    className={`text-[10px] font-bold px-2 py-0.5 rounded-full ${
                      gmail.status === 'connected'
                        ? 'bg-emerald-500/20 text-emerald-300'
                        : gmail.status === 'error'
                        ? 'bg-rose-500/20 text-rose-300'
                        : 'bg-slate-700 text-slate-300'
                    }`}
                  >
                    {gmail.status === 'connected'
                      ? 'LIVE'
                      : gmail.status === 'connecting'
                      ? 'CONNECTING'
                      : gmail.status === 'error'
                      ? 'ERROR'
                      : 'NOT CONNECTED'}
                  </span>
                </div>

                {gmail.status === 'connected' ? (
                  <>
                    <p className="text-xs text-slate-300">
                      Watching <span className="font-semibold text-white">{gmail.email}</span>.
                      New emails are scanned every {POLL_INTERVAL_MS / 1000}s while this app is open.
                      {gmail.lastChecked &&
                        ` Last checked ${gmail.lastChecked.toLocaleTimeString()}.`}
                    </p>
                    <div className="flex items-center justify-between">
                      <div>
                        <p className="text-xs font-semibold text-white">
                          Also speak for safe emails
                        </p>
                        <p className="text-[11px] text-slate-400">
                          Handy while testing. Turn off to hear only threats.
                        </p>
                      </div>
                      <button
                        type="button"
                        role="switch"
                        aria-checked={announceSafe}
                        aria-label="Also speak for safe emails"
                        onClick={() => setAnnounceSafe(!announceSafe)}
                        className={`w-11 h-6 rounded-full p-0.5 transition-colors flex items-center ${
                          announceSafe
                            ? 'bg-emerald-500 justify-end'
                            : 'bg-slate-700 justify-start'
                        }`}
                      >
                        <span className="w-5 h-5 rounded-full bg-white block" />
                      </button>
                    </div>
                    <div className="grid grid-cols-2 gap-2">
                      <button
                        type="button"
                        onClick={pollGmail}
                        className="py-2.5 rounded-xl bg-cyan-500/15 border border-cyan-500/40 text-cyan-300 font-semibold text-xs flex items-center justify-center gap-1.5"
                      >
                        <RefreshCw className="w-3.5 h-3.5" />
                        <span>Check now</span>
                      </button>
                      <button
                        type="button"
                        onClick={disconnectGmail}
                        className="py-2.5 rounded-xl bg-slate-800 border border-slate-700 text-slate-300 font-semibold text-xs"
                      >
                        Disconnect
                      </button>
                    </div>
                  </>
                ) : (
                  <>
                    <label className="block text-xs text-slate-300">
                      Google OAuth Client ID
                      <input
                        type="text"
                        value={clientId}
                        onChange={(e) =>
                          setClientId(
                            e.target.value
                              .replace(/\s/g, '')
                              .replace(/^[a-z][a-z0-9+.-]*:\/\//i, '')
                          )
                        }
                        placeholder="123456-abc.apps.googleusercontent.com"
                        autoCapitalize="none"
                        autoCorrect="off"
                        spellCheck={false}
                        className="mt-1 w-full bg-slate-950 border border-slate-800 focus:border-cyan-500 rounded-xl px-3 py-2.5 text-xs text-white placeholder-slate-600 outline-none"
                      />
                    </label>
                    <div className="flex items-center justify-between text-[11px] text-slate-400">
                      <span>{clientId.replace(/\s/g, '').length} characters</span>
                      <button
                        type="button"
                        onClick={() => {
                          localStorage.removeItem('vox-google-client-id');
                          setClientId('');
                        }}
                        className="text-cyan-400 underline"
                      >
                        Clear saved ID
                      </button>
                    </div>
                    <button
                      type="button"
                      onClick={connectGmail}
                      disabled={gmail.status === 'connecting'}
                      className="w-full py-3 rounded-xl bg-gradient-to-r from-cyan-500 to-emerald-500 text-slate-950 font-bold text-sm disabled:opacity-60"
                    >
                      {gmail.status === 'connecting'
                        ? 'Waiting for Google...'
                        : 'Connect Gmail (read-only)'}
                    </button>
                    <details className="text-[11px] text-slate-400">
                      <summary className="cursor-pointer text-slate-300 font-semibold">
                        How to get a Client ID (one time, free)
                      </summary>
                      <ol className="list-decimal pl-4 mt-2 space-y-1 leading-relaxed">
                        <li>Open console.cloud.google.com and create a project.</li>
                        <li>APIs &amp; Services &rarr; Library &rarr; enable <b>Gmail API</b>.</li>
                        <li>
                          OAuth consent screen &rarr; External &rarr; add your Gmail
                          address under <b>Test users</b>.
                        </li>
                        <li>
                          Credentials &rarr; Create &rarr; OAuth client ID &rarr;{' '}
                          <b>Web application</b>.
                        </li>
                        <li>
                          Under <b>Authorized JavaScript origins</b> add this exact
                          address: <b className="text-slate-200">{window.location.origin}</b>
                        </li>
                        <li>Copy the Client ID and paste it above.</li>
                      </ol>
                    </details>
                  </>
                )}

                {gmail.error && (
                  <div className="p-2.5 rounded-xl bg-rose-500/15 border border-rose-500/40 text-rose-300 text-xs flex items-start gap-2">
                    <AlertTriangle className="w-4 h-4 shrink-0" />
                    <span>{gmail.error}</span>
                  </div>
                )}
              </div>

              {/* Auto-Detection Permissions */}
              <div className="bg-slate-800/40 border border-slate-800 rounded-2xl p-4 space-y-3">
                <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400">
                  Auto-Detection Permissions
                </h3>

                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-xs font-semibold text-white">
                      SMS Read & Intercept Access
                    </p>
                    <p className="text-[11px] text-slate-400">
                      Phones don&apos;t let web apps read SMS. Use the Scanner tab to paste a text
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => setSmsPermission(!smsPermission)}
                    className={`w-11 h-6 rounded-full p-0.5 transition-colors flex items-center ${
                      smsPermission
                        ? 'bg-emerald-500 justify-end'
                        : 'bg-slate-700 justify-start'
                    }`}
                  >
                    <span className="w-5 h-5 rounded-full bg-white block" />
                  </button>
                </div>

                <div className="flex items-center justify-between pt-2 border-t border-slate-800">
                  <div>
                    <p className="text-xs font-semibold text-white">
                      Live Inbox Monitoring
                    </p>
                    <p className="text-[11px] text-slate-400">
                      Scan new Gmail messages while the app is open
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => setEmailSyncPermission(!emailSyncPermission)}
                    className={`w-11 h-6 rounded-full p-0.5 transition-colors flex items-center ${
                      emailSyncPermission
                        ? 'bg-emerald-500 justify-end'
                        : 'bg-slate-700 justify-start'
                    }`}
                  >
                    <span className="w-5 h-5 rounded-full bg-white block" />
                  </button>
                </div>
              </div>

              {/* Voice Alert Synthesizer Controls */}
              <div className="bg-slate-800/40 border border-slate-800 rounded-2xl p-4 space-y-3.5">
                <div className="flex items-center justify-between">
                  <div>
                    <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400 flex items-center gap-1.5">
                      <Volume2 className="w-3.5 h-3.5 text-emerald-400" />
                      <span>Voice Alert Engine</span>
                    </h3>
                  </div>
                  <button
                    type="button"
                    onClick={() => setVoiceEnabled(!voiceEnabled)}
                    className={`w-11 h-6 rounded-full p-0.5 transition-colors flex items-center ${
                      voiceEnabled
                        ? 'bg-emerald-500 justify-end'
                        : 'bg-slate-700 justify-start'
                    }`}
                  >
                    <span className="w-5 h-5 rounded-full bg-white block" />
                  </button>
                </div>

                {/* Voice Selection */}
                {voices.length > 0 && (
                  <div>
                    <label className="block text-xs text-slate-300 mb-1">
                      Alert Voice Profile
                    </label>
                    <select
                      value={selectedVoiceURI}
                      onChange={(e) => setSelectedVoiceURI(e.target.value)}
                      className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-xs text-white outline-none"
                    >
                      {voices.map((v) => (
                        <option key={v.voiceURI} value={v.voiceURI}>
                          {v.name} ({v.lang})
                        </option>
                      ))}
                    </select>
                  </div>
                )}

                {/* Speech Speed Slider */}
                <div>
                  <div className="flex justify-between text-xs mb-1">
                    <span className="text-slate-300">Alert Speaking Speed</span>
                    <span className="text-emerald-400 font-mono">
                      {speechRate.toFixed(1)}x
                    </span>
                  </div>
                  <input
                    type="range"
                    min="0.7"
                    max="1.5"
                    step="0.1"
                    value={speechRate}
                    onChange={(e) => setSpeechRate(parseFloat(e.target.value))}
                    className="w-full accent-emerald-500"
                  />
                </div>

                {/* Test Voice Alert Button */}
                <button
                  type="button"
                  onClick={() =>
                    speakAlert(
                      'Warning! VoxGuard voice alert test. Suspicious phishing link detected in incoming SMS. Do not click the link.',
                      true
                    )
                  }
                  className="w-full py-2.5 rounded-xl bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/40 text-emerald-300 font-semibold text-xs flex items-center justify-center gap-2 transition-all"
                >
                  <Volume2 className="w-4 h-4" />
                  <span>Test Spoken Voice Alert</span>
                </button>
              </div>

              {/* Sign Out Button */}
              <button
                type="button"
                onClick={() => {
                  stopSpeaking();
                  disconnectGmail();
                  setUser(null);
                }}
                className="w-full py-3 rounded-xl bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/30 text-rose-400 font-semibold text-xs flex items-center justify-center gap-2"
              >
                <LogOut className="w-4 h-4" />
                <span>Sign Out & Unlink Device</span>
              </button>
            </div>
          )}
        </main>

        {/* Bottom Mobile Navigation Bar */}
        <nav className="bg-slate-950/95 backdrop-blur-md border-t border-slate-800 px-3 py-2 grid grid-cols-4 gap-1 shrink-0">
          {[
            { id: 'home', label: 'Shield', icon: Home },
            { id: 'scanner', label: 'Scanner', icon: Scan },
            { id: 'history', label: 'Alerts', icon: History },
            { id: 'settings', label: 'Account', icon: Settings },
          ].map((nav) => {
            const Icon = nav.icon;
            const isActive = activeTab === nav.id;
            return (
              <button
                key={nav.id}
                type="button"
                onClick={() => setActiveTab(nav.id)}
                className={`py-2 rounded-xl flex flex-col items-center justify-center gap-1 transition-all ${
                  isActive
                    ? 'bg-emerald-500/15 text-emerald-400 font-bold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <Icon
                  className={`w-5 h-5 ${isActive ? 'text-emerald-400' : ''}`}
                />
                <span className="text-[10px]">{nav.label}</span>
              </button>
            );
          })}
        </nav>
      </div>
    </div>
  );
}
