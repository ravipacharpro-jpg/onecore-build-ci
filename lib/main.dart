import 'dart:async';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  SystemChrome.setPreferredOrientations([DeviceOrientation.portraitUp]);
  runApp(const OneCoreApp());
}

class OneCoreApp extends StatelessWidget {
  const OneCoreApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      title: 'OneCore',
      theme: ThemeData(
        useMaterial3: true,
        scaffoldBackgroundColor: const Color(0xFFF6F3EA),
        fontFamily: 'Roboto',
      ),
      home: const OneCoreHomeScreen(),
    );
  }
}

enum LoaderStage { login, checking, granted, downloading, error }

class OneCoreHomeScreen extends StatefulWidget {
  const OneCoreHomeScreen({super.key});

  @override
  State<OneCoreHomeScreen> createState() => _OneCoreHomeScreenState();
}

class _OneCoreHomeScreenState extends State<OneCoreHomeScreen> {
  static const _channel = MethodChannel('com.onecore.loader/shield');
  static const _eventChannel = EventChannel('com.onecore.loader/progress');

  final TextEditingController _keyCtrl = TextEditingController();
  LoaderStage _stage = LoaderStage.login;
  double _progress = 0.0;
  String _errorMsg = '';
  String _statusText = 'Downloading online core resources...';
  StreamSubscription? _sub;

  static const _ink = Color(0xFF23252C);
  static const _cream = Color(0xFFF6F3EA);
  static const _cardBg = Color(0xFFFCFBF7);
  static const _coral = Color(0xFF337FFA);
  static const _teal = Color(0xFF14B8A6);

  @override
  void initState() {
    super.initState();
    _sub = _eventChannel.receiveBroadcastStream().listen((event) {
      if (!mounted || event is! Map) return;
      final s = event['stage']?.toString() ?? '';
      final p = (event['progress'] as num?)?.toDouble() ?? 0.0;
      setState(() {
        if (s == 'checking') _stage = LoaderStage.checking;
        else if (s == 'granted') _stage = LoaderStage.granted;
        else if (s == 'downloading') {
          _stage = LoaderStage.downloading;
          _progress = p.clamp(0.0, 100.0);
          final msg = event['message']?.toString() ?? '';
          _statusText = msg.isNotEmpty ? msg : 'Downloading online core resources...';
        } else if (s == 'error') {
          _stage = LoaderStage.error;
          _errorMsg = event['message']?.toString() ?? 'Verification failed';
        }
      });
    });
  }

  @override
  void dispose() {
    _sub?.cancel();
    _keyCtrl.dispose();
    super.dispose();
  }

  String get _bubbleText {
    switch (_stage) {
      case LoaderStage.login:
        return "Hi. I'm OneCore. Enter your\nlicense key.";
      case LoaderStage.checking:
        return "Checking... almost there.";
      case LoaderStage.granted:
        return "Access granted! Welcome\naboard.";
      case LoaderStage.downloading:
        return "Downloading... this is the\nfun part.";
      case LoaderStage.error:
        return "Oops! Check your key\nand try again.";
    }
  }

  Future<void> _pasteKey() async {
    final data = await Clipboard.getData(Clipboard.kTextPlain);
    final txt = data?.text?.trim() ?? '';
    if (txt.isNotEmpty) {
      setState(() => _keyCtrl.text = txt);
    }
  }

  Future<void> _accessLoader() async {
    final key = _keyCtrl.text.trim();
    if (key.isEmpty) {
      setState(() {
        _stage = LoaderStage.error;
        _errorMsg = 'Please enter a valid license key.';
      });
      return;
    }
    setState(() {
      _stage = LoaderStage.checking;
      _errorMsg = '';
      _progress = 0.0;
    });
    try {
      await _channel.invokeMethod('verifyAndLaunch', {'key': key});
      if (!mounted) return;
      if (_stage == LoaderStage.downloading || _stage == LoaderStage.checking) {
        setState(() {
          _stage = LoaderStage.granted;
          _progress = 1.0;
        });
      }
    } on PlatformException catch (e) {
      if (!mounted) return;
      setState(() {
        _stage = LoaderStage.error;
        _errorMsg = e.message ?? 'Security or gateway verification failed.';
      });
    }
  }

  Future<void> _openTelegram() async {
    try {
      await _channel.invokeMethod('openTelegram');
    } catch (_) {}
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: _cream,
      body: CustomPaint(
        painter: _DotGridPainter(),
        child: SafeArea(
          child: Center(
            child: SingleChildScrollView(
              padding: const EdgeInsets.symmetric(horizontal: 22, vertical: 20),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  _SpeechBubble(text: _bubbleText),
                  const SizedBox(height: 10),
                  Stack(
                    clipBehavior: Clip.none,
                    alignment: Alignment.topCenter,
                    children: [
                      // Robot Head behind top edge of card
                      Positioned(
                        top: -78,
                        child: _BotHead(),
                      ),
                      // Main Neo-Brutalist Card
                      Container(
                        margin: const EdgeInsets.only(top: 12),
                        width: double.infinity,
                        constraints: const BoxConstraints(maxWidth: 360),
                        decoration: BoxDecoration(
                          color: _cardBg,
                          borderRadius: BorderRadius.circular(24),
                          border: Border.all(color: _ink, width: 2.2),
                          boxShadow: const [
                            BoxShadow(color: _ink, offset: Offset(6, 7), blurRadius: 0),
                          ],
                        ),
                        padding: const EdgeInsets.fromLTRB(22, 34, 22, 26),
                        child: _buildCardBody(),
                      ),
                      // Left & Right gripping hands
                      Positioned(top: -2, left: 32, child: _BotHand()),
                      Positioned(top: -2, right: 32, child: _BotHand()),
                      // Bottom feet
                      Positioned(bottom: -13, left: 68, child: _BotFoot()),
                      Positioned(bottom: -13, right: 68, child: _BotFoot()),
                    ],
                  ),
                  const SizedBox(height: 24),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildCardBody() {
    switch (_stage) {
      case LoaderStage.checking:
        return Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            const Text(
              'System Security Check',
              textAlign: TextAlign.center,
              style: TextStyle(fontSize: 20, fontWeight: FontWeight.w800, color: _ink),
            ),
            const SizedBox(height: 24),
            SizedBox(
              width: 56,
              height: 56,
              child: CircularProgressIndicator(
                strokeWidth: 4.5,
                valueColor: const AlwaysStoppedAnimation<Color>(_coral),
                backgroundColor: Colors.grey.shade300,
              ),
            ),
            const SizedBox(height: 22),
            const Text(
              'Verifying License Key on Secure\nDatabase...',
              textAlign: TextAlign.center,
              style: TextStyle(fontSize: 13.5, fontWeight: FontWeight.w700, color: _coral),
            ),
          ],
        );

      case LoaderStage.granted:
        return Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            const Text(
              'Access Granted',
              textAlign: TextAlign.center,
              style: TextStyle(fontSize: 21, fontWeight: FontWeight.w800, color: _ink),
            ),
            const SizedBox(height: 22),
            Container(
              width: 60,
              height: 60,
              decoration: BoxDecoration(
                shape: BoxShape.circle,
                border: Border.all(color: _teal, width: 3),
              ),
              child: const Icon(Icons.check_rounded, color: _teal, size: 34),
            ),
            const SizedBox(height: 20),
            const Text(
              'License Verified Successfully!',
              textAlign: TextAlign.center,
              style: TextStyle(fontSize: 14, fontWeight: FontWeight.w700, color: _teal),
            ),
          ],
        );

      case LoaderStage.downloading:
        return Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            const Text(
              'Updating Engine',
              textAlign: TextAlign.center,
              style: TextStyle(fontSize: 20, fontWeight: FontWeight.w800, color: _ink),
            ),
            const SizedBox(height: 20),
            SizedBox(
              width: 56,
              height: 56,
              child: CircularProgressIndicator(
                strokeWidth: 4.5,
                valueColor: const AlwaysStoppedAnimation<Color>(_coral),
                backgroundColor: Colors.grey.shade300,
              ),
            ),
            const SizedBox(height: 18),
            Text(
              _statusText,
              textAlign: TextAlign.center,
              style: TextStyle(fontSize: 13, fontWeight: FontWeight.w700, color: _coral),
            ),
            const SizedBox(height: 14),
            ClipRRect(
              borderRadius: BorderRadius.circular(999),
              child: LinearProgressIndicator(
                minHeight: 8,
                value: _progress > 0 ? _progress / 100.0 : null,
                backgroundColor: Colors.grey.shade300,
                valueColor: const AlwaysStoppedAnimation<Color>(_coral),
              ),
            ),
            const SizedBox(height: 10),
            Text(
              '${_progress.toInt()}%',
              style: const TextStyle(fontSize: 14, fontWeight: FontWeight.w800, color: _ink),
            ),
          ],
        );

      case LoaderStage.login:
      case LoaderStage.error:
        return Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            const Text(
              'ONECORE LOADER.LOAD\nUP.LEVEL UP',
              textAlign: TextAlign.center,
              style: TextStyle(
                fontSize: 19,
                height: 1.2,
                fontWeight: FontWeight.w900,
                letterSpacing: -0.3,
                color: _ink,
              ),
            ),
            const SizedBox(height: 20),
            Container(
              decoration: BoxDecoration(
                color: const Color(0xFFF3F0E6),
                borderRadius: BorderRadius.circular(14),
                border: Border.all(color: Colors.grey.shade400, width: 1.4),
              ),
              child: TextField(
                controller: _keyCtrl,
                style: const TextStyle(fontSize: 14.5, fontWeight: FontWeight.w600, color: _ink),
                decoration: InputDecoration(
                  hintText: 'Enter License Key',
                  hintStyle: TextStyle(color: Colors.grey.shade600, fontWeight: FontWeight.w500),
                  prefixIcon: Icon(Icons.person_rounded, color: Colors.grey.shade600, size: 20),
                  border: InputBorder.none,
                  contentPadding: const EdgeInsets.symmetric(horizontal: 14, vertical: 14),
                ),
              ),
            ),
            if (_stage == LoaderStage.error && _errorMsg.isNotEmpty) ...[
              const SizedBox(height: 10),
              Text(
                _errorMsg,
                textAlign: TextAlign.center,
                style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w700, color: Colors.redAccent),
              ),
            ],
            const SizedBox(height: 14),
            _NeoButton(
              label: 'PASTE KEY',
              icon: Icons.content_paste_rounded,
              bgColor: Colors.white,
              fgColor: _ink,
              onTap: _pasteKey,
            ),
            const SizedBox(height: 12),
            _NeoButton(
              label: 'ACCESS LOADER',
              bgColor: _coral,
              fgColor: Colors.white,
              onTap: _accessLoader,
            ),
            const SizedBox(height: 16),
            GestureDetector(
              onTap: _openTelegram,
              child: const Text(
                'GET LICENSE VIA TELEGRAM',
                style: TextStyle(
                  fontSize: 12.5,
                  fontWeight: FontWeight.w800,
                  color: _coral,
                  letterSpacing: 0.4,
                ),
              ),
            ),
          ],
        );
    }
  }
}

class _NeoButton extends StatelessWidget {
  final String label;
  final IconData? icon;
  final Color bgColor;
  final Color fgColor;
  final VoidCallback onTap;

  const _NeoButton({
    required this.label,
    this.icon,
    required this.bgColor,
    required this.fgColor,
    required this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    return GestureDetector(
      onTap: onTap,
      child: Container(
        width: double.infinity,
        height: 48,
        decoration: BoxDecoration(
          color: bgColor,
          borderRadius: BorderRadius.circular(14),
          border: Border.all(color: const Color(0xFF23252C), width: 2),
          boxShadow: const [
            BoxShadow(color: Color(0xFF23252C), offset: Offset(0, 4), blurRadius: 0),
          ],
        ),
        child: Row(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            if (icon != null) ...[
              Icon(icon, size: 17, color: fgColor),
              const SizedBox(width: 8),
            ],
            Text(
              label,
              style: TextStyle(
                fontSize: 14,
                fontWeight: FontWeight.w900,
                letterSpacing: 0.6,
                color: fgColor,
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _SpeechBubble extends StatelessWidget {
  final String text;
  const _SpeechBubble({required this.text});

  @override
  Widget build(BuildContext context) {
    return Column(
      mainAxisSize: MainAxisSize.min,
      children: [
        Container(
          constraints: const BoxConstraints(maxWidth: 260),
          padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 11),
          decoration: BoxDecoration(
            color: Colors.white,
            borderRadius: BorderRadius.circular(14),
            border: Border.all(color: const Color(0xFF23252C), width: 2),
            boxShadow: const [
              BoxShadow(color: Color(0xFF23252C), offset: Offset(3, 3), blurRadius: 0),
            ],
          ),
          child: Text(
            text,
            textAlign: TextAlign.center,
            style: const TextStyle(fontSize: 12.5, fontWeight: FontWeight.w700, color: Color(0xFF23252C)),
          ),
        ),
        Container(width: 2.2, height: 10, color: const Color(0xFF23252C)),
      ],
    );
  }
}

class _BotHead extends StatelessWidget {
  @override
  Widget build(BuildContext context) {
    const ink = Color(0xFF23252C);
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Container(
          width: 10,
          height: 28,
          decoration: BoxDecoration(
            color: Colors.white,
            borderRadius: const BorderRadius.horizontal(left: Radius.circular(6)),
            border: Border.all(color: ink, width: 2),
          ),
        ),
        Container(
          width: 116,
          height: 82,
          padding: const EdgeInsets.all(10),
          decoration: BoxDecoration(
            color: Colors.white,
            borderRadius: BorderRadius.circular(22),
            border: Border.all(color: ink, width: 2.2),
          ),
          child: Container(
            decoration: BoxDecoration(
              color: ink,
              borderRadius: BorderRadius.circular(14),
            ),
            child: Column(
              mainAxisAlignment: MainAxisAlignment.center,
              children: [
                Row(
                  mainAxisAlignment: MainAxisAlignment.center,
                  children: [
                    Container(width: 14, height: 18, decoration: BoxDecoration(color: Colors.white, borderRadius: BorderRadius.circular(5))),
                    const SizedBox(width: 22),
                    Container(width: 14, height: 18, decoration: BoxDecoration(color: Colors.white, borderRadius: BorderRadius.circular(5))),
                  ],
                ),
                const SizedBox(height: 8),
                Container(width: 14, height: 4, decoration: BoxDecoration(color: Colors.white, borderRadius: BorderRadius.circular(3))),
              ],
            ),
          ),
        ),
        Container(
          width: 10,
          height: 28,
          decoration: BoxDecoration(
            color: Colors.white,
            borderRadius: const BorderRadius.horizontal(right: Radius.circular(6)),
            border: Border.all(color: ink, width: 2),
          ),
        ),
      ],
    );
  }
}

class _BotHand extends StatelessWidget {
  @override
  Widget build(BuildContext context) {
    return Container(
      width: 42,
      height: 26,
      decoration: BoxDecoration(
        color: Colors.white,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: const Color(0xFF23252C), width: 2),
      ),
      child: Row(
        mainAxisAlignment: MainAxisAlignment.spaceEvenly,
        children: [
          Container(width: 1.8, height: 14, color: const Color(0xFF23252C)),
          Container(width: 1.8, height: 14, color: const Color(0xFF23252C)),
        ],
      ),
    );
  }
}

class _BotFoot extends StatelessWidget {
  @override
  Widget build(BuildContext context) {
    return Container(
      width: 46,
      height: 22,
      decoration: BoxDecoration(
        color: Colors.white,
        borderRadius: BorderRadius.circular(11),
        border: Border.all(color: const Color(0xFF23252C), width: 2),
      ),
    );
  }
}

class _DotGridPainter extends CustomPainter {
  @override
  void paint(Canvas canvas, Size size) {
    final paint = Paint()..color = const Color(0xFFDAD5C7);
    const step = 20.0;
    for (double y = 0; y < size.height; y += step) {
      for (double x = 0; x < size.width; x += step) {
        canvas.drawCircle(Offset(x, y), 1.3, paint);
      }
    }
  }

  @override
  bool shouldRepaint(covariant CustomPainter oldDelegate) => false;
}
