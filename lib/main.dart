import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:path/path.dart' show join;
import 'package:sqflite/sqflite.dart';
import 'package:crypto/crypto.dart';

// ==================== main ====================
void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const SaqyakApp());
}

// ==================== App Strings ====================
class AppStrings {
  static const appName = 'سقياك لدارك';
  static const appTagline = 'نظام إدارة مشاريع المياه';
  static const defaultPriceNote = 'السعر الافتراضي 2300 ريال لكل 1000 لتر';
}

// ==================== Colors ====================
class AppColors {
  static const Color primary = Color(0xFF1565C0);
  static const Color primaryDark = Color(0xFF0D47A1);
  static const Color primaryLight = Color(0xFF64B5F6);
  static const Color accent = Color(0xFF0288D1);
  static const Color background = Color(0xFFF5F7FA);
  static const Color surface = Colors.white;
  static const Color success = Color(0xFF2E7D32);
  static const Color warning = Color(0xFFF9A825);
  static const Color error = Color(0xFFC62828);
  static const Color textPrimary = Color(0xFF212121);
  static const Color textSecondary = Color(0xFF616161);
  static const Color divider = Color(0xFFE0E0E0);
}

// ==================== Theme ====================
class AppTheme {
  static ThemeData light() {
    final base = ThemeData(
      useMaterial3: true,
      colorScheme: ColorScheme.fromSeed(
        seedColor: AppColors.primary,
        brightness: Brightness.light,
      ),
      scaffoldBackgroundColor: AppColors.background,
    );

    return base.copyWith(
      appBarTheme: const AppBarTheme(
        backgroundColor: AppColors.primary,
        foregroundColor: Colors.white,
        elevation: 2,
        centerTitle: true,
      ),
      elevatedButtonTheme: ElevatedButtonThemeData(
        style: ElevatedButton.styleFrom(
          backgroundColor: AppColors.primary,
          foregroundColor: Colors.white,
          padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 14),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(10),
          ),
        ),
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: Colors.white,
        contentPadding: const EdgeInsets.symmetric(horizontal: 14, vertical: 14),
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: AppColors.divider),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: AppColors.divider),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: AppColors.primary, width: 2),
        ),
      ),
    );
  }
}

// ==================== App Root ====================
class SaqyakApp extends StatelessWidget {
  const SaqyakApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'سقياك لدارك',
      debugShowCheckedModeBanner: false,
      theme: AppTheme.light(),
      locale: const Locale('ar'),
      supportedLocales: const [Locale('ar')],
      localizationsDelegates: const [
        GlobalMaterialLocalizations.delegate,
        GlobalWidgetsLocalizations.delegate,
        GlobalCupertinoLocalizations.delegate,
      ],
      builder: (context, child) => Directionality(
        textDirection: TextDirection.rtl,
        child: child ?? const SizedBox(),
      ),
      home: const SplashScreen(),
    );
  }
}

// ==================== Models ====================
class AppUser {
  final int id;
  final String username;
  final String fullName;
  final String roleName;
  final List<String> permissions;

  AppUser({
    required this.id,
    required this.username,
    required this.fullName,
    required this.roleName,
    required this.permissions,
  });

  bool can(String permissionCode) => permissions.contains(permissionCode);
}

class AuthResult {
  final bool success;
  final AppUser? user;
  final String? message;

  AuthResult._(this.success, this.user, this.message);

  factory AuthResult.ok(AppUser user) => AuthResult._(true, user, null);
  factory AuthResult.fail(String message) => AuthResult._(false, null, message);
}

class AreaItem {
  final int id;
  final String name;
  AreaItem({required this.id, required this.name});
}

class CustomerItem {
  final int id;
  final String? code;
  final String name;
  final String? phone;
  final String? address;
  final int? areaId;
  final String? areaName;
  final double balance;
  final int isActive;

  CustomerItem({
    required this.id,
    this.code,
    required this.name,
    this.phone,
    this.address,
    this.areaId,
    this.areaName,
    required this.balance,
    required this.isActive,
  });
}

// ==================== Auth Service ====================
class AuthService {
  static Future<AuthResult> login(String username, String password) async {
    final db = await DatabaseHelper.instance.database;
    await DatabaseHelper.instance.ensureDefaultData(db);

    final trimmed = username.trim();

    if (trimmed.isEmpty || password.isEmpty) {
      return AuthResult.fail('يرجى إدخال اسم المستخدم وكلمة المرور');
    }

    final users = await db.query(
      'users',
      where: 'username = ? AND is_active = 1',
      whereArgs: [trimmed],
      limit: 1,
    );

    if (users.isEmpty) {
      return AuthResult.fail('اسم المستخدم غير موجود أو الحساب موقوف');
    }

    final row = users.first;
    final salt = row['salt'] as String;
    final storedHash = row['password_hash'] as String;
    final computed = sha256.convert(utf8.encode('$salt:$password')).toString();

    if (computed != storedHash) {
      return AuthResult.fail('كلمة المرور غير صحيحة');
    }

    final userId = row['id'] as int;
    final roleId = row['role_id'] as int;

    final roleRows = await db.query(
      'roles',
      where: 'id = ?',
      whereArgs: [roleId],
      limit: 1,
    );
    final roleName = roleRows.isNotEmpty
        ? roleRows.first['name'] as String
        : 'unknown';

    final permRows = await db.rawQuery('''
      SELECT p.code FROM permissions p
      INNER JOIN role_permissions rp ON rp.permission_id = p.id
      WHERE rp.role_id = ?
    ''', [roleId]);
    final permissions = permRows.map((e) => e['code'] as String).toList();

    await db.insert('audit_log', {
      'user_id': userId,
      'action': 'login',
      'entity': 'users',
      'entity_id': userId,
      'details': 'تسجيل دخول المستخدم $trimmed',
    });

    final user = AppUser(
      id: userId,
      username: trimmed,
      fullName: row['full_name'] as String,
      roleName: roleName,
      permissions: permissions,
    );

    return AuthResult.ok(user);
  }

  static Future<void> logoutLog(AppUser user) async {
    try {
      final db = await DatabaseHelper.instance.database;
      await db.insert('audit_log', {
        'user_id': user.id,
        'action': 'logout',
        'entity': 'users',
        'entity_id': user.id,
        'details': 'تسجيل خروج المستخدم ${user.username}',
      });
    } catch (_) {}
  }
}

// ==================== Price Service ====================
class PriceService {
  static Future<double> getEffectivePrice({
    int? serviceTypeId,
    int? areaId,
  }) async {
    final db = await DatabaseHelper.instance.database;
    await DatabaseHelper.instance.ensureDefaultData(db);

    final today = DateTime.now().toIso8601String().substring(0, 10);

    final rows = await db.rawQuery('''
      SELECT price_per_1000l FROM price_list
      WHERE (service_type_id = ? OR service_type_id IS NULL)
        AND (area_id = ? OR area_id IS NULL)
        AND effective_from <= ?
        AND (effective_to IS NULL OR effective_to >= ?)
      ORDER BY
        CASE WHEN service_type_id IS NOT NULL THEN 0 ELSE 1 END,
        CASE WHEN area_id IS NOT NULL THEN 0 ELSE 1 END,
        effective_from DESC
      LIMIT 1
    ''', [serviceTypeId, areaId, today, today]);

    if (rows.isNotEmpty) {
      return (rows.first['price_per_1000l'] as num).toDouble();
    }

    final setting = await db.query(
      'app_settings',
      where: 'key = ?',
      whereArgs: ['default_price_per_1000l'],
      limit: 1,
    );
    if (setting.isNotEmpty) {
      return double.tryParse(setting.first['value'] as String) ?? 2300.0;
    }
    return 2300.0;
  }

  static Future<String?> setPrice({
    required AppUser user,
    required double pricePer1000l,
    int? serviceTypeId,
    int? areaId,
  }) async {
    if (!user.can('price.manage')) {
      return 'ليس لديك صلاحية تعديل الأسعار';
    }
    if (pricePer1000l <= 0) {
      return 'السعر يجب أن يكون أكبر من صفر';
    }

    final db = await DatabaseHelper.instance.database;
    final today = DateTime.now().toIso8601String().substring(0, 10);

    await db.insert('price_list', {
      'service_type_id': serviceTypeId,
      'area_id': areaId,
      'price_per_1000l': pricePer1000l,
      'effective_from': today,
      'created_by': user.id,
    });

    await db.insert('audit_log', {
      'user_id': user.id,
      'action': 'price.update',
      'entity': 'price_list',
      'details':
          'تحديث السعر إلى $pricePer1000l لكل 1000 لتر (خدمة: $serviceTypeId، منطقة: $areaId)',
    });

    return null;
  }
}

// ==================== Customer Service ====================
class CustomerService {
  static Future<List<AreaItem>> getAreas() async {
    final db = await DatabaseHelper.instance.database;
    final rows = await db.query('areas', orderBy: 'name ASC');
    return rows
        .map((r) => AreaItem(id: r['id'] as int, name: r['name'] as String))
        .toList();
  }

  static Future<String?> addArea(AppUser user, String name) async {
    if (!user.can('customer.create')) return 'لا تملك صلاحية إضافة مناطق';
    final trimmed = name.trim();
    if (trimmed.isEmpty) return 'أدخل اسم المنطقة';

    final db = await DatabaseHelper.instance.database;
    final exists = await db.query('areas',
        where: 'name = ?', whereArgs: [trimmed], limit: 1);
    if (exists.isNotEmpty) return 'المنطقة موجودة مسبقاً';

    await db.insert('areas', {'name': trimmed});
    return null;
  }

  static Future<List<CustomerItem>> getCustomers({String search = ''}) async {
    final db = await DatabaseHelper.instance.database;
    final q = search.trim();

    List<Map<String, Object?>> rows;
    if (q.isEmpty) {
      rows = await db.rawQuery('''
        SELECT c.*, a.name AS area_name
        FROM customers c
        LEFT JOIN areas a ON a.id = c.area_id
        ORDER BY c.id DESC
      ''');
    } else {
      rows = await db.rawQuery('''
        SELECT c.*, a.name AS area_name
        FROM customers c
        LEFT JOIN areas a ON a.id = c.area_id
        WHERE c.name LIKE ? OR IFNULL(c.phone,'') LIKE ? OR IFNULL(c.code,'') LIKE ?
        ORDER BY c.id DESC
      ''', ['%$q%', '%$q%', '%$q%']);
    }

    return rows.map((r) {
      return CustomerItem(
        id: r['id'] as int,
        code: r['code'] as String?,
        name: r['name'] as String,
        phone: r['phone'] as String?,
        address: r['address'] as String?,
        areaId: r['area_id'] as int?,
        areaName: r['area_name'] as String?,
        balance: (r['balance'] as num).toDouble(),
        isActive: (r['is_active'] as num).toInt(),
      );
    }).toList();
  }

  static Future<int> addCustomer({
    required AppUser user,
    required String name,
    String? phone,
    String? address,
    int? areaId,
    double openingBalance = 0,
    String? meterNumber,
  }) async {
    final db = await DatabaseHelper.instance.database;

    final code =
        'C-${DateTime.now().millisecondsSinceEpoch.toString().substring(7)}';

    final id = await db.insert('customers', {
      'code': code,
      'name': name.trim(),
      'phone': phone?.trim(),
      'address': address?.trim(),
      'area_id': areaId,
      'opening_balance': openingBalance,
      'balance': openingBalance,
      'is_active': 1,
    });

    if (meterNumber != null && meterNumber.trim().isNotEmpty) {
      await db.insert('customer_meters', {
        'customer_id': id,
        'meter_number': meterNumber.trim(),
        'last_reading': 0,
        'is_active': 1,
      });
    }

    await db.insert('audit_log', {
      'user_id': user.id,
      'action': 'customer.create',
      'entity': 'customers',
      'entity_id': id,
      'details': 'إضافة عميل جديد: ${name.trim()}',
    });

    return id;
  }

  static Future<void> updateCustomer({
    required AppUser user,
    required int id,
    required String name,
    String? phone,
    String? address,
    int? areaId,
    required int isActive,
  }) async {
    final db = await DatabaseHelper.instance.database;

    await db.update(
      'customers',
      {
        'name': name.trim(),
        'phone': phone?.trim(),
        'address': address?.trim(),
        'area_id': areaId,
        'is_active': isActive,
      },
      where: 'id = ?',
      whereArgs: [id],
    );

    await db.insert('audit_log', {
      'user_id': user.id,
      'action': 'customer.update',
      'entity': 'customers',
      'entity_id': id,
      'details': 'تعديل بيانات العميل: ${name.trim()}',
    });
  }
}

// ==================== Splash Screen ====================
class SplashScreen extends StatefulWidget {
  const SplashScreen({super.key});

  @override
  State<SplashScreen> createState() => _SplashScreenState();
}

class _SplashScreenState extends State<SplashScreen> {
  String _status = 'جاري تهيئة قاعدة البيانات...';
  bool _loading = true;

  @override
  void initState() {
    super.initState();
    _init();
  }

  Future<void> _init() async {
    try {
      final db = await DatabaseHelper.instance.database;
      await DatabaseHelper.instance.ensureDefaultData(db);

      final users = await db.query('users');
      final roles = await db.query('roles');
      final permissions = await db.query('permissions');
      final accounts = await db.query('chart_of_accounts');
      final settings = await db.query('app_settings');
      final funds = await db.query('operating_funds');

      if (!mounted) return;
      setState(() {
        _loading = false;
        _status = 'تم التهيئة بنجاح\n'
            'المستخدمون: ${users.length}  |  الأدوار: ${roles.length}\n'
            'الصلاحيات: ${permissions.length}  |  الحسابات: ${accounts.length}\n'
            'الإعدادات: ${settings.length}  |  الصناديق: ${funds.length}';
      });

      await Future.delayed(const Duration(milliseconds: 1000));
      if (!mounted) return;
      Navigator.of(context).pushReplacement(
        MaterialPageRoute(builder: (_) => const LoginScreen()),
      );
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _loading = false;
        _status = 'خطأ: $e';
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: AppColors.primary,
      body: Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              const Icon(Icons.water_drop, color: Colors.white, size: 80),
              const SizedBox(height: 16),
              const Text(
                AppStrings.appName,
                style: TextStyle(
                  color: Colors.white,
                  fontSize: 28,
                  fontWeight: FontWeight.bold,
                ),
              ),
              const SizedBox(height: 8),
              const Text(
                AppStrings.appTagline,
                style: TextStyle(color: Colors.white70, fontSize: 16),
              ),
              const SizedBox(height: 40),
              if (_loading) const CircularProgressIndicator(color: Colors.white),
              const SizedBox(height: 24),
              Text(
                _status,
                textAlign: TextAlign.center,
                style: const TextStyle(color: Colors.white, fontSize: 14),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

// ==================== Login Screen ====================
class LoginScreen extends StatefulWidget {
  const LoginScreen({super.key});

  @override
  State<LoginScreen> createState() => _LoginScreenState();
}

class _LoginScreenState extends State<LoginScreen> {
  final _formKey = GlobalKey<FormState>();
  final _usernameCtrl = TextEditingController();
  final _passwordCtrl = TextEditingController();

  bool _loading = false;
  bool _obscure = true;
  String? _error;

  @override
  void dispose() {
    _usernameCtrl.dispose();
    _passwordCtrl.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    if (!_formKey.currentState!.validate()) return;
    setState(() {
      _loading = true;
      _error = null;
    });

    final res = await AuthService.login(
      _usernameCtrl.text,
      _passwordCtrl.text,
    );

    if (!mounted) return;
    if (res.success && res.user != null) {
      Navigator.of(context).pushReplacement(
        MaterialPageRoute(builder: (_) => DashboardScreen(user: res.user!)),
      );
    } else {
      setState(() {
        _loading = false;
        _error = res.message ?? 'فشل تسجيل الدخول';
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: AppColors.primary,
      body: SafeArea(
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(24),
            child: Card(
              elevation: 6,
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(18),
              ),
              child: Padding(
                padding: const EdgeInsets.all(22),
                child: Form(
                  key: _formKey,
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      const Icon(Icons.water_drop,
                          color: AppColors.primary, size: 64),
                      const SizedBox(height: 8),
                      const Text(
                        AppStrings.appName,
                        style: TextStyle(
                          fontSize: 22,
                          fontWeight: FontWeight.bold,
                          color: AppColors.primaryDark,
                        ),
                      ),
                      const SizedBox(height: 4),
                      const Text(
                        'تسجيل الدخول إلى النظام',
                        style: TextStyle(
                          fontSize: 14,
                          color: AppColors.textSecondary,
                        ),
                      ),
                      const SizedBox(height: 20),
                      TextFormField(
                        controller: _usernameCtrl,
                        textInputAction: TextInputAction.next,
                        decoration: const InputDecoration(
                          labelText: 'اسم المستخدم',
                          prefixIcon: Icon(Icons.person_outline),
                        ),
                        validator: (v) => (v == null || v.trim().isEmpty)
                            ? 'أدخل اسم المستخدم'
                            : null,
                      ),
                      const SizedBox(height: 14),
                      TextFormField(
                        controller: _passwordCtrl,
                        obscureText: _obscure,
                        textInputAction: TextInputAction.done,
                        onFieldSubmitted: (_) => _submit(),
                        decoration: InputDecoration(
                          labelText: 'كلمة المرور',
                          prefixIcon: const Icon(Icons.lock_outline),
                          suffixIcon: IconButton(
                            icon: Icon(_obscure
                                ? Icons.visibility_outlined
                                : Icons.visibility_off_outlined),
                            onPressed: () =>
                                setState(() => _obscure = !_obscure),
                          ),
                        ),
                        validator: (v) => (v == null || v.isEmpty)
                            ? 'أدخل كلمة المرور'
                            : null,
                      ),
                      if (_error != null) ...[
                        const SizedBox(height: 12),
                        Container(
                          width: double.infinity,
                          padding: const EdgeInsets.all(10),
                          decoration: BoxDecoration(
                            color: AppColors.error.withOpacity(0.08),
                            borderRadius: BorderRadius.circular(8),
                            border: Border.all(
                              color: AppColors.error.withOpacity(0.4),
                            ),
                          ),
                          child: Text(
                            _error!,
                            style: const TextStyle(
                              color: AppColors.error,
                              fontSize: 13,
                            ),
                            textAlign: TextAlign.center,
                          ),
                        ),
                      ],
                      const SizedBox(height: 18),
                      SizedBox(
                        width: double.infinity,
                        child: ElevatedButton(
                          onPressed: _loading ? null : _submit,
                          child: _loading
                              ? const SizedBox(
                                  height: 20,
                                  width: 20,
                                  child: CircularProgressIndicator(
                                    strokeWidth: 2,
                                    color: Colors.white,
                                  ),
                                )
                              : const Text(
                                  'دخول',
                                  style: TextStyle(
                                    fontSize: 16,
                                    fontWeight: FontWeight.bold,
                                  ),
                                ),
                        ),
                      ),
                      const SizedBox(height: 12),
                      const Text(
                        'المستخدم الافتراضي: admin / admin123',
                        style: TextStyle(
                          fontSize: 12,
                          color: AppColors.textSecondary,
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

// ==================== Dashboard Screen ====================
class DashboardScreen extends StatefulWidget {
  final AppUser user;
  const DashboardScreen({super.key, required this.user});

  @override
  State<DashboardScreen> createState() => _DashboardScreenState();
}

class _DashboardScreenState extends State<DashboardScreen> {
  int _customersCount = 0;
  int _invoicesCount = 0;
  double _cashBalance = 0;
  double _unpaidTotal = 0;
  bool _loading = true;

  @override
  void initState() {
    super.initState();
    _loadStats();
  }

  Future<void> _loadStats() async {
    try {
      final db = await DatabaseHelper.instance.database;

      final c = await db.rawQuery('SELECT COUNT(*) AS c FROM customers');
      final i = await db.rawQuery('SELECT COUNT(*) AS c FROM invoices');
      final cash = await db.rawQuery(
          'SELECT COALESCE(SUM(debit - credit), 0) AS bal FROM journal_entry_lines l INNER JOIN chart_of_accounts a ON a.id = l.account_id WHERE a.code = ?',
          ['1100']);
      final unpaid = await db.rawQuery(
          "SELECT COALESCE(SUM(remaining), 0) AS s FROM invoices WHERE status IN ('issued','partial')");

      if (!mounted) return;
      setState(() {
        _customersCount = (c.first['c'] as num).toInt();
        _invoicesCount = (i.first['c'] as num).toInt();
        _cashBalance = (cash.first['bal'] as num).toDouble();
        _unpaidTotal = (unpaid.first['s'] as num).toDouble();
        _loading = false;
      });
    } catch (_) {
      if (!mounted) return;
      setState(() => _loading = false);
    }
  }

  Future<void> _logout() async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('تسجيل الخروج'),
        content: const Text('هل تريد تسجيل الخروج من التطبيق؟'),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: const Text('إلغاء'),
          ),
          ElevatedButton(
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('خروج'),
          ),
        ],
      ),
    );
    if (confirmed == true && mounted) {
      await AuthService.logoutLog(widget.user);
      if (!mounted) return;
      Navigator.of(context).pushReplacement(
        MaterialPageRoute(builder: (_) => const LoginScreen()),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final user = widget.user;

    return Scaffold(
      appBar: AppBar(
        title: const Text('لوحة التحكم'),
        actions: [
          IconButton(
            tooltip: 'تسجيل الخروج',
            icon: const Icon(Icons.logout),
            onPressed: _logout,
          ),
        ],
      ),
      body: RefreshIndicator(
        onRefresh: _loadStats,
        child: ListView(
          padding: const EdgeInsets.all(16),
          children: [
            Card(
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Row(
                  children: [
                    CircleAvatar(
                      radius: 26,
                      backgroundColor: AppColors.primary.withOpacity(0.12),
                      child: const Icon(Icons.person,
                          color: AppColors.primary, size: 28),
                    ),
                    const SizedBox(width: 14),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            user.fullName,
                            style: const TextStyle(
                              fontSize: 18,
                              fontWeight: FontWeight.bold,
                              color: AppColors.textPrimary,
                            ),
                          ),
                          const SizedBox(height: 4),
                          Text(
                            'الدور: ${_roleArabic(user.roleName)}  •  ${user.username}',
                            style: const TextStyle(
                              fontSize: 13,
                              color: AppColors.textSecondary,
                            ),
                          ),
                        ],
                      ),
                    ),
                    Container(
                      padding: const EdgeInsets.symmetric(
                          horizontal: 10, vertical: 6),
                      decoration: BoxDecoration(
                        color: AppColors.success.withOpacity(0.12),
                        borderRadius: BorderRadius.circular(20),
                      ),
                      child: Text(
                        '${user.permissions.length} صلاحية',
                        style: const TextStyle(
                          fontSize: 12,
                          color: AppColors.success,
                          fontWeight: FontWeight.bold,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ),
            const SizedBox(height: 12),
            GridView.count(
              crossAxisCount: 2,
              shrinkWrap: true,
              physics: const NeverScrollableScrollPhysics(),
              crossAxisSpacing: 12,
              mainAxisSpacing: 12,
              childAspectRatio: 1.7,
              children: [
                _statCard(
                  title: 'العملاء',
                  value: _loading ? '...' : '$_customersCount',
                  icon: Icons.people_alt_outlined,
                  color: AppColors.primary,
                ),
                _statCard(
                  title: 'الفواتير',
                  value: _loading ? '...' : '$_invoicesCount',
                  icon: Icons.receipt_long_outlined,
                  color: AppColors.accent,
                ),
                _statCard(
                  title: 'الصندوق',
                  value: _loading
                      ? '...'
                      : '${_cashBalance.toStringAsFixed(0)} ريال',
                  icon: Icons.account_balance_wallet_outlined,
                  color: AppColors.success,
                ),
                _statCard(
                  title: 'ديون غير محصلة',
                  value: _loading
                      ? '...'
                      : '${_unpaidTotal.toStringAsFixed(0)} ريال',
                  icon: Icons.warning_amber_rounded,
                  color: AppColors.warning,
                ),
              ],
            ),
            const SizedBox(height: 18),
            const Text(
              'الوحدات المتاحة حسب صلاحياتك',
              style: TextStyle(
                fontSize: 16,
                fontWeight: FontWeight.bold,
                color: AppColors.textPrimary,
              ),
            ),
            const SizedBox(height: 10),
            ..._buildModules(user),
          ],
        ),
      ),
    );
  }

  String _roleArabic(String role) {
    switch (role) {
      case 'admin':
        return 'المدير العام';
      case 'accountant':
        return 'محاسب';
      case 'filler':
        return 'موظف تعبئة';
      case 'motor':
        return 'موظف ماطور';
      case 'viewer':
        return 'مشاهدة فقط';
      default:
        return role;
    }
  }

  Widget _statCard({
    required String title,
    required String value,
    required IconData icon,
    required Color color,
  }) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Row(
          children: [
            Container(
              padding: const EdgeInsets.all(8),
              decoration: BoxDecoration(
                color: color.withOpacity(0.12),
                borderRadius: BorderRadius.circular(10),
              ),
              child: Icon(icon, color: color, size: 22),
            ),
            const SizedBox(width: 10),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                mainAxisAlignment: MainAxisAlignment.center,
                children: [
                  Text(
                    title,
                    style: const TextStyle(
                      fontSize: 12,
                      color: AppColors.textSecondary,
                    ),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    value,
                    style: const TextStyle(
                      fontSize: 15,
                      fontWeight: FontWeight.bold,
                      color: AppColors.textPrimary,
                    ),
                    overflow: TextOverflow.ellipsis,
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }

  List<Widget> _buildModules(AppUser user) {
    final modules = <Map<String, dynamic>>[
      {
        'title': 'العملاء والمناطق',
        'icon': Icons.people_outline,
        'perm': 'customer.view',
        'screen': () => CustomersScreen(user: user),
      },
      {
        'title': 'الأسعار والتعرفة',
        'icon': Icons.price_change_outlined,
        'perm': 'customer.view',
        'screen': () => PricesScreen(user: user),
      },
      {
        'title': 'إصدار فاتورة',
        'icon': Icons.post_add_outlined,
        'perm': 'invoice.create',
      },
      {
        'title': 'الفواتير',
        'icon': Icons.receipt_long_outlined,
        'perm': 'invoice.view',
      },
      {
        'title': 'التحصيل والمدفوعات',
        'icon': Icons.payments_outlined,
        'perm': 'payment.create',
      },
      {
        'title': 'قواعد التوزيع',
        'icon': Icons.call_split,
        'perm': 'distribution.rule.manage',
      },
      {
        'title': 'المستحقات والصرف',
        'icon': Icons.account_balance_outlined,
        'perm': 'distribution.view',
      },
      {
        'title': 'الموظفون',
        'icon': Icons.badge_outlined,
        'perm': 'employee.manage',
      },
      {
        'title': 'الرواتب والسلف',
        'icon': Icons.money_outlined,
        'perm': 'salary.manage',
      },
      {
        'title': 'المصروفات والصندوق',
        'icon': Icons.request_quote_outlined,
        'perm': 'expense.manage',
      },
      {
        'title': 'التقارير',
        'icon': Icons.bar_chart_outlined,
        'perm': 'report.profit_loss',
      },
      {
        'title': 'الإعدادات والصلاحيات',
        'icon': Icons.settings_outlined,
        'perm': 'settings.manage',
      },
      {
        'title': 'النسخ الاحتياطي',
        'icon': Icons.backup_outlined,
        'perm': 'backup.create',
      },
    ];

    final visible =
        modules.where((m) => user.can(m['perm'] as String)).toList();

    if (visible.isEmpty) {
      return [
        const Card(
          child: Padding(
            padding: EdgeInsets.all(16),
            child: Text(
              'لا توجد وحدات متاحة لصلاحياتك الحالية.',
              textAlign: TextAlign.center,
              style: TextStyle(color: AppColors.textSecondary),
            ),
          ),
        ),
      ];
    }

    return visible.map((m) {
      return Card(
        margin: const EdgeInsets.only(bottom: 10),
        child: ListTile(
          leading: CircleAvatar(
            backgroundColor: AppColors.primary.withOpacity(0.10),
            child: Icon(m['icon'] as IconData, color: AppColors.primary),
          ),
          title: Text(
            m['title'] as String,
            style: const TextStyle(
              fontWeight: FontWeight.w600,
              color: AppColors.textPrimary,
            ),
          ),
          trailing: const Icon(Icons.arrow_forward_ios,
              size: 16, color: AppColors.textSecondary),
          onTap: () async {
            if (m['screen'] != null) {
              await Navigator.of(context).push(
                MaterialPageRoute(builder: (_) => (m['screen'] as Function())),
              );
              _loadStats();
            } else {
              ScaffoldMessenger.of(context).showSnackBar(
                SnackBar(
                  content: Text(
                      'وحدة «${m['title']}» ستُبنى في المراحل القادمة بإذن الله'),
                  duration: const Duration(seconds: 2),
                ),
              );
            }
          },
        ),
      );
    }).toList();
  }
}

// ==================== Customers Screen ====================
class CustomersScreen extends StatefulWidget {
  final AppUser user;
  const CustomersScreen({super.key, required this.user});

  @override
  State<CustomersScreen> createState() => _CustomersScreenState();
}

class _CustomersScreenState extends State<CustomersScreen> {
  final _searchCtrl = TextEditingController();
  List<CustomerItem> _customers = [];
  List<AreaItem> _areas = [];
  bool _loading = true;

  @override
  void initState() {
    super.initState();
    _reload();
  }

  @override
  void dispose() {
    _searchCtrl.dispose();
    super.dispose();
  }

  Future<void> _reload() async {
    setState(() => _loading = true);
    _areas = await CustomerService.getAreas();
    _customers = await CustomerService.getCustomers(search: _searchCtrl.text);
    if (!mounted) return;
    setState(() => _loading = false);
  }

  Future<void> _openForm({CustomerItem? existing}) async {
    final canCreate = widget.user.can('customer.create');
    final canEdit = widget.user.can('customer.edit');

    if (existing == null && !canCreate) {
      _snack('ليس لديك صلاحية إضافة عملاء');
      return;
    }
    if (existing != null && !canEdit) {
      _snack('ليس لديك صلاحية تعديل العملاء');
      return;
    }

    final nameCtrl = TextEditingController(text: existing?.name ?? '');
    final phoneCtrl = TextEditingController(text: existing?.phone ?? '');
    final addressCtrl = TextEditingController(text: existing?.address ?? '');
    final openingCtrl = TextEditingController(text: '0');
    final meterCtrl = TextEditingController();
    int? selectedAreaId = existing?.areaId ??
        (_areas.isNotEmpty ? _areas.first.id : null);
    bool isActive = existing == null ? true : existing.isActive == 1;

    final saved = await showDialog<bool>(
      context: context,
      builder: (ctx) {
        return StatefulBuilder(
          builder: (ctx, setDState) {
            return AlertDialog(
              title: Text(existing == null ? 'إضافة عميل' : 'تعديل عميل'),
              content: SingleChildScrollView(
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    TextField(
                      controller: nameCtrl,
                      decoration:
                          const InputDecoration(labelText: 'اسم العميل *'),
                    ),
                    const SizedBox(height: 10),
                    TextField(
                      controller: phoneCtrl,
                      keyboardType: TextInputType.phone,
                      decoration: const InputDecoration(labelText: 'الهاتف'),
                    ),
                    const SizedBox(height: 10),
                    TextField(
                      controller: addressCtrl,
                      decoration: const InputDecoration(labelText: 'العنوان'),
                    ),
                    const SizedBox(height: 10),
                    DropdownButtonFormField<int>(
                      value: selectedAreaId,
                      decoration: const InputDecoration(labelText: 'المنطقة'),
                      items: _areas
                          .map((a) => DropdownMenuItem<int>(
                                value: a.id,
                                child: Text(a.name),
                              ))
                          .toList(),
                      onChanged: (v) => setDState(() => selectedAreaId = v),
                    ),
                    if (existing == null) ...[
                      const SizedBox(height: 10),
                      TextField(
                        controller: openingCtrl,
                        keyboardType:
                            const TextInputType.numberWithOptions(decimal: true),
                        decoration: const InputDecoration(
                          labelText: 'الرصيد الافتتاحي (مديونية)',
                          hintText: 'موجب = مدين، سالب = دائن',
                        ),
                      ),
                      const SizedBox(height: 10),
                      TextField(
                        controller: meterCtrl,
                        decoration:
                            const InputDecoration(labelText: 'رقم العداد (اختياري)'),
                      ),
                    ] else ...[
                      const SizedBox(height: 6),
                      SwitchListTile(
                        contentPadding: EdgeInsets.zero,
                        title: const Text('الحساب نشط'),
                        value: isActive,
                        onChanged: (v) => setDState(() => isActive = v),
                      ),
                    ],
                  ],
                ),
              ),
              actions: [
                TextButton(
                  onPressed: () => Navigator.pop(ctx, false),
                  child: const Text('إلغاء'),
                ),
                ElevatedButton(
                  onPressed: () async {
                    if (nameCtrl.text.trim().isEmpty) {
                      _snack('اسم العميل مطلوب');
                      return;
                    }
                    if (existing == null) {
                      final opening =
                          double.tryParse(openingCtrl.text.trim()) ?? 0;
                      await CustomerService.addCustomer(
                        user: widget.user,
                        name: nameCtrl.text,
                        phone: phoneCtrl.text,
                        address: addressCtrl.text,
                        areaId: selectedAreaId,
                        openingBalance: opening,
                        meterNumber: meterCtrl.text,
                      );
                    } else {
                      await CustomerService.updateCustomer(
                        user: widget.user,
                        id: existing.id,
                        name: nameCtrl.text,
                        phone: phoneCtrl.text,
                        address: addressCtrl.text,
                        areaId: selectedAreaId,
                        isActive: isActive ? 1 : 0,
                      );
                    }
                    if (ctx.mounted) Navigator.pop(ctx, true);
                  },
                  child: const Text('حفظ'),
                ),
              ],
            );
          },
        );
      },
    );

    if (saved == true) _reload();
  }

  Future<void> _openAreasDialog() async {
    final nameCtrl = TextEditingController();
    await showDialog(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('إدارة المناطق'),
        content: SizedBox(
          width: double.maxFinite,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              if (widget.user.can('customer.create'))
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: nameCtrl,
                        decoration:
                            const InputDecoration(labelText: 'اسم منطقة جديدة'),
                      ),
                    ),
                    const SizedBox(width: 8),
                    ElevatedButton(
                      onPressed: () async {
                        final err =
                            await CustomerService.addArea(widget.user, nameCtrl.text);
                        if (err != null) {
                          _snack(err);
                        } else {
                          nameCtrl.clear();
                          _areas = await CustomerService.getAreas();
                          if (ctx.mounted) setState(() {});
                        }
                      },
                      child: const Text('إضافة'),
                    ),
                  ],
                ),
              const SizedBox(height: 10),
              Flexible(
                child: ListView(
                  shrinkWrap: true,
                  children: _areas
                      .map((a) => ListTile(
                            dense: true,
                            leading: const Icon(Icons.location_on_outlined),
                            title: Text(a.name),
                          ))
                      .toList(),
                ),
              ),
            ],
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('إغلاق'),
          ),
        ],
      ),
    );
    _reload();
  }

  void _snack(String msg) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text(msg), duration: const Duration(seconds: 2)),
    );
  }

  @override
  Widget build(BuildContext context) {
    final canCreate = widget.user.can('customer.create');

    return Scaffold(
      appBar: AppBar(
        title: const Text('العملاء والمناطق'),
        actions: [
          IconButton(
            tooltip: 'المناطق',
            icon: const Icon(Icons.location_city_outlined),
            onPressed: _openAreasDialog,
          ),
        ],
      ),
      floatingActionButton: canCreate
          ? FloatingActionButton.extended(
              onPressed: () => _openForm(),
              icon: const Icon(Icons.person_add_alt_1),
              label: const Text('عميل جديد'),
            )
          : null,
      body: Column(
        children: [
          Padding(
            padding: const EdgeInsets.all(12),
            child: TextField(
              controller: _searchCtrl,
              onChanged: (_) => _reload(),
              decoration: const InputDecoration(
                hintText: 'بحث بالاسم أو الهاتف أو الكود...',
                prefixIcon: Icon(Icons.search),
              ),
            ),
          ),
          Expanded(
            child: _loading
                ? const Center(child: CircularProgressIndicator())
                : _customers.isEmpty
                    ? const Center(
                        child: Text(
                          'لا يوجد عملاء بعد. اضغط «عميل جديد» للإضافة.',
                          style: TextStyle(color: AppColors.textSecondary),
                        ),
                      )
                    : RefreshIndicator(
                        onRefresh: _reload,
                        child: ListView.builder(
                          padding: const EdgeInsets.fromLTRB(12, 0, 12, 80),
                          itemCount: _customers.length,
                          itemBuilder: (_, i) {
                            final c = _customers[i];
                            final bal = c.balance;
                            final balColor = bal > 0
                                ? AppColors.error
                                : (bal < 0
                                    ? AppColors.success
                                    : AppColors.textSecondary);
                            final balLabel = bal > 0
                                ? 'مدين: ${bal.toStringAsFixed(0)} ريال'
                                : (bal < 0
                                    ? 'دائن: ${bal.abs().toStringAsFixed(0)} ريال'
                                    : 'الرصيد: 0 ريال');

                            return Card(
                              margin: const EdgeInsets.only(bottom: 10),
                              child: ListTile(
                                leading: CircleAvatar(
                                  backgroundColor:
                                      AppColors.primary.withOpacity(0.10),
                                  child: Text(
                                    c.name.isNotEmpty ? c.name[0] : '؟',
                                    style: const TextStyle(
                                      color: AppColors.primary,
                                      fontWeight: FontWeight.bold,
                                    ),
                                  ),
                                ),
                                title: Text(
                                  c.name,
                                  style: TextStyle(
                                    fontWeight: FontWeight.w600,
                                    color: c.isActive == 1
                                        ? AppColors.textPrimary
                                        : AppColors.textSecondary,
                                  ),
                                ),
                                subtitle: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    const SizedBox(height: 2),
                                    Text(
                                      '${c.areaName ?? 'بدون منطقة'}${c.phone != null && c.phone!.isNotEmpty ? ' • ${c.phone}' : ''}',
                                      style: const TextStyle(fontSize: 12),
                                    ),
                                    const SizedBox(height: 2),
                                    Text(
                                      balLabel,
                                      style: TextStyle(
                                        fontSize: 12,
                                        color: balColor,
                                        fontWeight: FontWeight.bold,
                                      ),
                                    ),
                                  ],
                                ),
                                trailing: c.isActive == 1
                                    ? null
                                    : const Chip(
                                        label: Text('موقوف',
                                            style: TextStyle(fontSize: 10)),
                                      ),
                                onTap: () => _openForm(existing: c),
                              ),
                            );
                          },
                        ),
                      ),
          ),
        ],
      ),
    );
  }
}

// ==================== Prices Screen ====================
class PricesScreen extends StatefulWidget {
  final AppUser user;
  const PricesScreen({super.key, required this.user});

  @override
  State<PricesScreen> createState() => _PricesScreenState();
}

class _PricesScreenState extends State<PricesScreen> {
  double _defaultPrice = 2300;
  List<Map<String, Object?>> _rows = [];
  List<Map<String, Object?>> _serviceTypes = [];
  List<AreaItem> _areas = [];
  bool _loading = true;

  @override
  void initState() {
    super.initState();
    _reload();
  }

  Future<void> _reload() async {
    setState(() => _loading = true);
    final db = await DatabaseHelper.instance.database;

    _defaultPrice = await PriceService.getEffectivePrice();
    _serviceTypes = await db.query('service_types', orderBy: 'id ASC');
    _areas = await CustomerService.getAreas();

    _rows = await db.rawQuery('''
      SELECT p.*, s.name AS service_name, a.name AS area_name
      FROM price_list p
      LEFT JOIN service_types s ON s.id = p.service_type_id
      LEFT JOIN areas a ON a.id = p.area_id
      ORDER BY p.id DESC
      LIMIT 50
    ''');

    if (!mounted) return;
    setState(() => _loading = false);
  }

  Future<void> _openPriceDialog() async {
    if (!widget.user.can('price.manage')) {
      _snack('لا تملك صلاحية تعديل الأسعار (للمدير فقط)');
      return;
    }

    final priceCtrl =
        TextEditingController(text: _defaultPrice.toStringAsFixed(0));
    int? serviceId =
        _serviceTypes.isNotEmpty ? _serviceTypes.first['id'] as int : null;
    int? areaId = null;

    final saved = await showDialog<bool>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDState) => AlertDialog(
          title: const Text('تعرفة جديدة'),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                TextField(
                  controller: priceCtrl,
                  keyboardType:
                      const TextInputType.numberWithOptions(decimal: true),
                  decoration: const InputDecoration(
                    labelText: 'السعر لكل 1000 لتر (ريال) *',
                  ),
                ),
                const SizedBox(height: 10),
                DropdownButtonFormField<int>(
                  value: serviceId,
                  decoration: const InputDecoration(labelText: 'نوع الخدمة'),
                  items: _serviceTypes
                      .map((s) => DropdownMenuItem<int>(
                            value: s['id'] as int,
                            child: Text(s['name'] as String),
                          ))
                      .toList(),
                  onChanged: (v) => setDState(() => serviceId = v),
                ),
                const SizedBox(height: 10),
                DropdownButtonFormField<int?>(
                  value: areaId,
                  decoration: const InputDecoration(labelText: 'المنطقة (اختياري)'),
                  items: [
                    const DropdownMenuItem<int?>(
                      value: null,
                      child: Text('جميع المناطق'),
                    ),
                    ..._areas.map((a) => DropdownMenuItem<int?>(
                          value: a.id,
                          child: Text(a.name),
                        )),
                  ],
                  onChanged: (v) => setDState(() => areaId = v),
                ),
              ],
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(ctx, false),
              child: const Text('إلغاء'),
            ),
            ElevatedButton(
              onPressed: () async {
                final price = double.tryParse(priceCtrl.text.trim());
                if (price == null || price <= 0) {
                  _snack('أدخل سعراً صحيحاً');
                  return;
                }
                final err = await PriceService.setPrice(
                  user: widget.user,
                  pricePer1000l: price,
                  serviceTypeId: serviceId,
                  areaId: areaId,
                );
                if (err != null) {
                  _snack(err);
                } else if (ctx.mounted) {
                  Navigator.pop(ctx, true);
                }
              },
              child: const Text('حفظ'),
            ),
          ],
        ),
      ),
    );

    if (saved == true) _reload();
  }

  void _snack(String msg) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text(msg), duration: const Duration(seconds: 2)),
    );
  }

  @override
  Widget build(BuildContext context) {
    final canManage = widget.user.can('price.manage');

    return Scaffold(
      appBar: AppBar(
        title: const Text('الأسعار والتعرفة'),
        actions: [
          if (canManage)
            IconButton(
              tooltip: 'إضافة تعرفة',
              icon: const Icon(Icons.add),
              onPressed: _openPriceDialog,
            ),
        ],
      ),
      body: _loading
          ? const Center(child: CircularProgressIndicator())
          : ListView(
              padding: const EdgeInsets.all(16),
              children: [
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(16),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        const Text(
                          'السعر الافتراضي المعتمد',
                          style: TextStyle(
                            color: AppColors.textSecondary,
                            fontSize: 13,
                          ),
                        ),
                        const SizedBox(height: 6),
                        Text(
                          '${_defaultPrice.toStringAsFixed(0)} ريال / 1000 لتر',
                          style: const TextStyle(
                            fontSize: 22,
                            fontWeight: FontWeight.bold,
                            color: AppColors.primary,
                          ),
                        ),
                        const SizedBox(height: 8),
                        Text(
                          canManage
                              ? 'يمكنك إضافة تعرفة مخصصة حسب الخدمة أو المنطقة.'
                              : 'تعديل الأسعار متاح للمدير فقط حسب قواعد العمل.',
                          style: const TextStyle(
                            fontSize: 12,
                            color: AppColors.textSecondary,
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
                const SizedBox(height: 14),
                const Text(
                  'سجل التعرفات',
                  style: TextStyle(
                    fontSize: 16,
                    fontWeight: FontWeight.bold,
                  ),
                ),
                const SizedBox(height: 8),
                if (_rows.isEmpty)
                  const Card(
                    child: Padding(
                      padding: EdgeInsets.all(16),
                      child: Text(
                        'لا توجد تعرفات مخصصة بعد، يتم استخدام السعر الافتراضي.',
                        style: TextStyle(color: AppColors.textSecondary),
                      ),
                    ),
                  )
                else
                  ..._rows.map((r) {
                    final price =
                        (r['price_per_1000l'] as num).toDouble();
                    final service =
                        (r['service_name'] as String?) ?? 'جميع الخدمات';
                    final area =
                        (r['area_name'] as String?) ?? 'جميع المناطق';
                    return Card(
                      margin: const EdgeInsets.only(bottom: 10),
                      child: ListTile(
                        leading: const CircleAvatar(
                          backgroundColor: Color(0x1F1565C0),
                          child: Icon(Icons.price_change_outlined,
                              color: AppColors.primary),
                        ),
                        title: Text('${price.toStringAsFixed(0)} ريال / 1000 لتر'),
                        subtitle: Text(
                          '$service • $area\nابتداءً من: ${r['effective_from']}',
                          style: const TextStyle(fontSize: 12),
                        ),
                        isThreeLine: true,
                      ),
                    );
                  }),
              ],
            ),
    );
  }
}

// ==================== Database Helper ====================
class DatabaseHelper {
  DatabaseHelper._();
  static final DatabaseHelper instance = DatabaseHelper._();

  static const String _dbName = 'saqyak_lidarak.db';
  static const int _dbVersion = 1;
  Database? _db;

  Future<Database> get database async {
    if (_db != null && _db!.isOpen) return _db!;
    _db = await _open();
    return _db!;
  }

  Future<Database> _open() async {
    final dbPath = await getDatabasesPath();
    final path = join(dbPath, _dbName);

    return openDatabase(
      path,
      version: _dbVersion,
      onConfigure: (db) async {
        await db.execute('PRAGMA foreign_keys = ON');
      },
      onCreate: (db, version) async {
        await MigrationV1.createSchema(db);
        await SeedData.seed(db);
      },
      onUpgrade: (db, oldVersion, newVersion) async {},
    );
  }

  Future<void> ensureDefaultData(Database db) async {
    final count = Sqflite.firstIntValue(
            await db.rawQuery('SELECT COUNT(*) FROM price_list')) ??
        0;
    if (count == 0) {
      final today = DateTime.now().toIso8601String().substring(0, 10);
      await db.insert('price_list', {
        'service_type_id': 1,
        'area_id': 1,
        'price_per_1000l': 2300,
        'effective_from': today,
      });
    }
  }

  Future<void> close() async {
    await _db?.close();
    _db = null;
  }
}

// ==================== Migration v1 ====================
class MigrationV1 {
  static Future<void> createSchema(Database db) async {
    final batch = db.batch();

    batch.execute('''
      CREATE TABLE roles (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE,
        description TEXT
      )
    ''');

    batch.execute('''
      CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        salt TEXT NOT NULL,
        full_name TEXT NOT NULL,
        phone TEXT,
        role_id INTEGER NOT NULL REFERENCES roles(id),
        is_active INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
      )
    ''');

    batch.execute('''
      CREATE TABLE permissions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        code TEXT NOT NULL UNIQUE,
        description TEXT
      )
    ''');

    batch.execute('''
      CREATE TABLE role_permissions (
        role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
        permission_id INTEGER NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
        PRIMARY KEY (role_id, permission_id)
      )
    ''');

    batch.execute('''
      CREATE TABLE audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER REFERENCES users(id),
        action TEXT NOT NULL,
        entity TEXT,
        entity_id INTEGER,
        details TEXT,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
      )
    ''');

    batch.execute('''
      CREATE TABLE areas (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE
      )
    ''');

    batch.execute('''
      CREATE TABLE customers (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        code TEXT UNIQUE,
        name TEXT NOT NULL,
        phone TEXT,
        address TEXT,
        area_id INTEGER REFERENCES areas(id),
        opening_balance REAL NOT NULL DEFAULT 0,
        balance REAL NOT NULL DEFAULT 0,
        is_active INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
      )
    ''');

    batch.execute('''
      CREATE TABLE customer_meters (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        customer_id INTEGER NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
        meter_number TEXT UNIQUE,
        last_reading REAL NOT NULL DEFAULT 0,
        is_active INTEGER NOT NULL DEFAULT 1
      )
    ''');

    batch.execute('''
      CREATE TABLE meter_readings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        meter_id INTEGER NOT NULL REFERENCES customer_meters(id),
        reading_date TEXT NOT NULL,
        previous_reading REAL,
        current_reading REAL NOT NULL,
        consumption REAL NOT NULL,
        invoice_id INTEGER,
        recorded_by INTEGER REFERENCES users(id)
      )
    ''');

    batch.execute('''
      CREATE TABLE service_types (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE,
        is_active INTEGER NOT NULL DEFAULT 1
      )
    ''');

    batch.execute('''
      CREATE TABLE price_list (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        service_type_id INTEGER REFERENCES service_types(id),
        area_id INTEGER REFERENCES areas(id),
        price_per_1000l REAL NOT NULL,
        effective_from TEXT NOT NULL,
        effective_to TEXT,
        created_by INTEGER REFERENCES users(id)
      )
    ''');

    batch.execute('''
      CREATE TABLE invoices (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        invoice_number TEXT NOT NULL UNIQUE,
        customer_id INTEGER NOT NULL REFERENCES customers(id),
        area_id INTEGER REFERENCES areas(id),
        service_type_id INTEGER REFERENCES service_types(id),
        quantity_liters REAL NOT NULL,
        unit_price_per_1000l REAL NOT NULL,
        subtotal REAL NOT NULL,
        discount REAL NOT NULL DEFAULT 0,
        total REAL NOT NULL,
        paid_amount REAL NOT NULL DEFAULT 0,
        remaining REAL NOT NULL,
        status TEXT NOT NULL DEFAULT 'issued',
        issued_by INTEGER NOT NULL REFERENCES users(id),
        issue_date TEXT NOT NULL,
        due_date TEXT,
        notes TEXT,
        reversed_by_invoice_id INTEGER,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
      )
    ''');

    batch.execute('''
      CREATE TABLE invoice_items (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        invoice_id INTEGER NOT NULL REFERENCES invoices(id) ON DELETE CASCADE,
        description TEXT,
        quantity REAL,
        unit_price REAL,
        total REAL
      )
    ''');

    batch.execute('''
      CREATE TABLE payments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        receipt_number TEXT UNIQUE,
        customer_id INTEGER NOT NULL REFERENCES customers(id),
        invoice_id INTEGER REFERENCES invoices(id),
        amount REAL NOT NULL,
        payment_method TEXT NOT NULL DEFAULT 'cash',
        payment_date TEXT NOT NULL,
        received_by INTEGER REFERENCES users(id),
        notes TEXT,
        status TEXT NOT NULL DEFAULT 'posted',
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
      )
    ''');

    batch.execute('''
      CREATE TABLE invoice_payments (
        invoice_id INTEGER NOT NULL REFERENCES invoices(id),
        payment_id INTEGER NOT NULL REFERENCES payments(id),
        amount REAL NOT NULL,
        PRIMARY KEY (invoice_id, payment_id)
      )
    ''');

    batch.execute('''
      CREATE TABLE employees (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER REFERENCES users(id),
        code TEXT UNIQUE,
        full_name TEXT NOT NULL,
        phone TEXT,
        job_title TEXT,
        base_salary REAL NOT NULL DEFAULT 0,
        hire_date TEXT,
        is_active INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
      )
    ''');

    batch.execute('''
      CREATE TABLE salaries (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        employee_id INTEGER NOT NULL REFERENCES employees(id),
        month TEXT NOT NULL,
        base_amount REAL NOT NULL,
        allowances REAL NOT NULL DEFAULT 0,
        deductions REAL NOT NULL DEFAULT 0,
        net_amount REAL NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending',
        journal_entry_id INTEGER
      )
    ''');

    batch.execute('''
      CREATE TABLE salary_payments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        salary_id INTEGER NOT NULL REFERENCES salaries(id),
        amount REAL NOT NULL,
        payment_date TEXT NOT NULL,
        paid_by INTEGER REFERENCES users(id),
        journal_entry_id INTEGER
      )
    ''');

    batch.execute('''
      CREATE TABLE advances (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        employee_id INTEGER NOT NULL REFERENCES employees(id),
        amount REAL NOT NULL,
        reason TEXT,
        issue_date TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'open',
        journal_entry_id INTEGER
      )
    ''');

    batch.execute('''
      CREATE TABLE advance_payments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        advance_id INTEGER NOT NULL REFERENCES advances(id),
        amount REAL NOT NULL,
        payment_date TEXT NOT NULL,
        received_by INTEGER REFERENCES users(id),
        journal_entry_id INTEGER
      )
    ''');

    batch.execute('''
      CREATE TABLE custodies (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        employee_id INTEGER NOT NULL REFERENCES employees(id),
        description TEXT NOT NULL,
        amount REAL NOT NULL,
        issue_date TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'open'
      )
    ''');

    batch.execute('''
      CREATE TABLE partners (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        phone TEXT,
        share_note TEXT,
        is_active INTEGER NOT NULL DEFAULT 1
      )
    ''');

    batch.execute('''
      CREATE TABLE distribution_rules (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        service_type_id INTEGER REFERENCES service_types(id),
        area_id INTEGER REFERENCES areas(id),
        priority INTEGER NOT NULL DEFAULT 0,
        effective_from TEXT NOT NULL,
        effective_to TEXT,
        is_active INTEGER NOT NULL DEFAULT 1,
        created_by INTEGER REFERENCES users(id)
      )
    ''');

    batch.execute('''
      CREATE TABLE distribution_rule_items (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        rule_id INTEGER NOT NULL REFERENCES distribution_rules(id) ON DELETE CASCADE,
        beneficiary_type TEXT NOT NULL,
        beneficiary_id INTEGER NOT NULL,
        calculation_type TEXT NOT NULL,
        value REAL NOT NULL,
        priority INTEGER NOT NULL DEFAULT 0
      )
    ''');

    batch.execute('''
      CREATE TABLE invoice_allocations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        invoice_id INTEGER NOT NULL REFERENCES invoices(id),
        rule_id INTEGER REFERENCES distribution_rules(id),
        rule_item_id INTEGER REFERENCES distribution_rule_items(id),
        beneficiary_type TEXT NOT NULL,
        beneficiary_id INTEGER NOT NULL,
        quantity_liters REAL NOT NULL,
        amount REAL NOT NULL,
        is_posted INTEGER NOT NULL DEFAULT 0,
        posted_at TEXT,
        journal_entry_id INTEGER,
        is_reversed INTEGER NOT NULL DEFAULT 0,
        reversed_by_entry_id INTEGER
      )
    ''');

    batch.execute('''
      CREATE TABLE employee_earnings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        employee_id INTEGER NOT NULL REFERENCES employees(id),
        source_type TEXT NOT NULL,
        source_id INTEGER,
        earned_amount REAL NOT NULL,
        paid_amount REAL NOT NULL DEFAULT 0,
        remaining REAL NOT NULL,
        status TEXT NOT NULL DEFAULT 'open',
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        journal_entry_id INTEGER
      )
    ''');

    batch.execute('''
      CREATE TABLE partner_earnings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        partner_id INTEGER NOT NULL REFERENCES partners(id),
        source_type TEXT NOT NULL,
        source_id INTEGER,
        earned_amount REAL NOT NULL,
        paid_amount REAL NOT NULL DEFAULT 0,
        remaining REAL NOT NULL,
        status TEXT NOT NULL DEFAULT 'open',
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        journal_entry_id INTEGER
      )
    ''');

    batch.execute('''
      CREATE TABLE operating_funds (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        fund_type TEXT NOT NULL,
        balance REAL NOT NULL DEFAULT 0,
        is_active INTEGER NOT NULL DEFAULT 1
      )
    ''');

    batch.execute('''
      CREATE TABLE fund_transactions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        fund_id INTEGER NOT NULL REFERENCES operating_funds(id),
        tx_type TEXT NOT NULL,
        amount REAL NOT NULL,
        source_type TEXT,
        source_id INTEGER,
        balance_after REAL,
        journal_entry_id INTEGER,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
      )
    ''');

    batch.execute('''
      CREATE TABLE payouts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        payout_number TEXT UNIQUE,
        beneficiary_type TEXT NOT NULL,
        beneficiary_id INTEGER NOT NULL,
        total_amount REAL NOT NULL,
        payout_date TEXT NOT NULL,
        paid_by INTEGER REFERENCES users(id),
        notes TEXT,
        status TEXT NOT NULL DEFAULT 'posted',
        journal_entry_id INTEGER
      )
    ''');

    batch.execute('''
      CREATE TABLE payout_items (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        payout_id INTEGER NOT NULL REFERENCES payouts(id) ON DELETE CASCADE,
        earning_type TEXT NOT NULL,
        earning_id INTEGER NOT NULL,
        amount REAL NOT NULL
      )
    ''');

    batch.execute('''
      CREATE TABLE chart_of_accounts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        code TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        account_type TEXT NOT NULL,
        parent_id INTEGER REFERENCES chart_of_accounts(id),
        is_system INTEGER NOT NULL DEFAULT 0,
        is_active INTEGER NOT NULL DEFAULT 1
      )
    ''');

    batch.execute('''
      CREATE TABLE journal_entries (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        entry_number TEXT UNIQUE,
        entry_date TEXT NOT NULL,
        description TEXT,
        reference_type TEXT,
        reference_id INTEGER,
        user_id INTEGER REFERENCES users(id),
        is_posted INTEGER NOT NULL DEFAULT 1,
        posted_at TEXT,
        is_reversed INTEGER NOT NULL DEFAULT 0,
        reversed_by_entry_id INTEGER,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
      )
    ''');

    batch.execute('''
      CREATE TABLE journal_entry_lines (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        entry_id INTEGER NOT NULL REFERENCES journal_entries(id) ON DELETE CASCADE,
        account_id INTEGER NOT NULL REFERENCES chart_of_accounts(id),
        debit REAL NOT NULL DEFAULT 0,
        credit REAL NOT NULL DEFAULT 0,
        description TEXT,
        CHECK (debit >= 0 AND credit >= 0),
        CHECK (debit = 0 OR credit = 0)
      )
    ''');

    batch.execute('''
      CREATE TABLE expenses (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        expense_number TEXT UNIQUE,
        description TEXT NOT NULL,
        amount REAL NOT NULL,
        expense_date TEXT NOT NULL,
        account_id INTEGER REFERENCES chart_of_accounts(id),
        paid_from TEXT NOT NULL DEFAULT 'cash',
        created_by INTEGER REFERENCES users(id),
        journal_entry_id INTEGER,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
      )
    ''');

    batch.execute('''
      CREATE TABLE revenues (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        revenue_number TEXT UNIQUE,
        description TEXT NOT NULL,
        amount REAL NOT NULL,
        revenue_date TEXT NOT NULL,
        account_id INTEGER REFERENCES chart_of_accounts(id),
        received_in TEXT NOT NULL DEFAULT 'cash',
        created_by INTEGER REFERENCES users(id),
        journal_entry_id INTEGER,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
      )
    ''');

    batch.execute('''
      CREATE TABLE cashbox_transactions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        tx_type TEXT NOT NULL,
        amount REAL NOT NULL,
        balance_after REAL,
        reference_type TEXT,
        reference_id INTEGER,
        journal_entry_id INTEGER,
        description TEXT,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
      )
    ''');

    batch.execute('''
      CREATE TABLE app_settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL,
        updated_at TEXT NOT NULL DEFAULT (datetime('now'))
      )
    ''');

    batch.execute('''
      CREATE TABLE backup_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        file_path TEXT NOT NULL,
        size_bytes INTEGER,
        created_by INTEGER REFERENCES users(id),
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
      )
    ''');

    batch.execute('CREATE INDEX idx_users_role ON users(role_id)');
    batch.execute('CREATE INDEX idx_invoices_customer ON invoices(customer_id)');
    batch.execute('CREATE INDEX idx_invoices_status ON invoices(status)');
    batch.execute('CREATE INDEX idx_invoices_date ON invoices(issue_date)');
    batch.execute('CREATE INDEX idx_payments_customer ON payments(customer_id)');
    batch.execute('CREATE INDEX idx_payments_invoice ON payments(invoice_id)');
    batch.execute('CREATE INDEX idx_allocations_inv ON invoice_allocations(invoice_id)');
    batch.execute('CREATE INDEX idx_allocations_ben ON invoice_allocations(beneficiary_type, beneficiary_id)');
    batch.execute('CREATE INDEX idx_emp_earn_emp ON employee_earnings(employee_id, status)');
    batch.execute('CREATE INDEX idx_partner_earn ON partner_earnings(partner_id, status)');
    batch.execute('CREATE INDEX idx_fund_tx ON fund_transactions(fund_id)');
    batch.execute('CREATE INDEX idx_je_ref ON journal_entries(reference_type, reference_id)');
    batch.execute('CREATE INDEX idx_jel_account ON journal_entry_lines(account_id)');
    batch.execute('CREATE INDEX idx_jel_entry ON journal_entry_lines(entry_id)');
    batch.execute('CREATE INDEX idx_cash_tx_date ON cashbox_transactions(created_at)');

    await batch.commit(noResult: true);
  }
}

// ==================== Seed Data ====================
class SeedData {
  static Future<void> seed(DatabaseExecutor db) async {
    await _seedRoles(db);
    await _seedPermissions(db);
    await _seedRolePermissions(db);
    await _seedChartOfAccounts(db);
    await _seedSettings(db);
    await _seedOperatingFunds(db);
    await _seedBasicLookups(db);
    await _seedDefaultPrice(db);
    await _seedAdminUser(db);
  }

  static Future<void> _seedRoles(DatabaseExecutor db) async {
    final roles = [
      {'name': 'admin', 'description': 'المدير العام - جميع الصلاحيات'},
      {'name': 'accountant', 'description': 'محاسب'},
      {'name': 'filler', 'description': 'موظف تعبئة'},
      {'name': 'motor', 'description': 'موظف ماطور'},
      {'name': 'viewer', 'description': 'مشاهدة فقط'},
    ];
    for (final r in roles) {
      await db.insert('roles', r);
    }
  }

  static Future<void> _seedPermissions(DatabaseExecutor db) async {
    final perms = <Map<String, String>>[
      {'code': 'invoice.create', 'description': 'إصدار فاتورة'},
      {'code': 'invoice.view', 'description': 'عرض الفواتير'},
      {'code': 'invoice.cancel', 'description': 'إلغاء فاتورة'},
      {'code': 'customer.create', 'description': 'إضافة عميل'},
      {'code': 'customer.edit', 'description': 'تعديل عميل'},
      {'code': 'customer.view', 'description': 'عرض العملاء'},
      {'code': 'payment.create', 'description': 'تسجيل دفعة'},
      {'code': 'payment.view', 'description': 'عرض المدفوعات'},
      {'code': 'distribution.rule.manage', 'description': 'إدارة قواعد التوزيع'},
      {'code': 'distribution.post', 'description': 'ترحيل توزيع الفواتير'},
      {'code': 'distribution.view', 'description': 'عرض التوزيعات والمستحقات'},
      {'code': 'payout.create', 'description': 'صرف مستحقات'},
      {'code': 'payout.view', 'description': 'عرض سندات الصرف'},
      {'code': 'employee.manage', 'description': 'إدارة الموظفين'},
      {'code': 'salary.manage', 'description': 'إدارة الرواتب'},
      {'code': 'advance.manage', 'description': 'إدارة السلف'},
      {'code': 'expense.manage', 'description': 'إدارة المصروفات'},
      {'code': 'revenue.manage', 'description': 'إدارة الإيرادات'},
      {'code': 'fund.manage', 'description': 'إدارة صناديق التشغيل'},
      {'code': 'report.profit_loss', 'description': 'تقرير الأرباح والخسائر'},
      {'code': 'report.earnings', 'description': 'تقرير مستحقات الموظفين'},
      {'code': 'report.partner', 'description': 'تقرير الشريك'},
      {'code': 'report.customer_stmt', 'description': 'كشف حساب عميل'},
      {'code': 'user.manage', 'description': 'إدارة المستخدمين'},
      {'code': 'role.manage', 'description': 'إدارة الأدوار والصلاحيات'},
      {'code': 'settings.manage', 'description': 'إدارة الإعدادات'},
      {'code': 'price.manage', 'description': 'تعديل الأسعار'},
      {'code': 'backup.create', 'description': 'إنشاء نسخة احتياطية'},
      {'code': 'backup.restore', 'description': 'استعادة نسخة احتياطية'},
      {'code': 'audit.view', 'description': 'عرض سجل التغييرات'},
    ];
    for (final p in perms) {
      await db.insert('permissions', p);
    }
  }

  static Future<void> _seedRolePermissions(DatabaseExecutor db) async {
    final roles = await db.query('roles');
    final perms = await db.query('permissions');

    final roleIdByName = {
      for (final r in roles) r['name'] as String: r['id'] as int
    };
    final permIdByCode = {
      for (final p in perms) p['code'] as String: p['id'] as int
    };

    final mapping = <String, List<String>>{
      'admin': permIdByCode.keys.toList(),
      'accountant': [
        'invoice.create', 'invoice.view', 'invoice.cancel',
        'customer.create', 'customer.edit', 'customer.view',
        'payment.create', 'payment.view',
        'distribution.post', 'distribution.view',
        'payout.create', 'payout.view',
        'expense.manage', 'revenue.manage', 'fund.manage',
        'report.profit_loss', 'report.earnings', 'report.partner',
        'report.customer_stmt', 'employee.manage', 'salary.manage',
        'advance.manage',
      ],
      'filler': [
        'invoice.create', 'invoice.view',
        'customer.view', 'distribution.view',
      ],
      'motor': [
        'invoice.create', 'invoice.view',
        'customer.view', 'distribution.view',
      ],
      'viewer': [
        'invoice.view', 'customer.view',
        'distribution.view', 'report.profit_loss',
        'report.earnings', 'report.partner', 'report.customer_stmt',
      ],
    };

    for (final entry in mapping.entries) {
      final roleId = roleIdByName[entry.key]!;
      for (final code in entry.value) {
        final permId = permIdByCode[code];
        if (permId != null) {
          await db.insert('role_permissions', {
            'role_id': roleId,
            'permission_id': permId,
          });
        }
      }
    }
  }

  static Future<void> _seedChartOfAccounts(DatabaseExecutor db) async {
    final accounts = [
      {'code': '1100', 'name': 'الصندوق (النقدية)', 'account_type': 'asset', 'is_system': 1},
      {'code': '1200', 'name': 'البنك', 'account_type': 'asset', 'is_system': 1},
      {'code': '1300', 'name': 'العملاء (مدينون)', 'account_type': 'asset', 'is_system': 1},
      {'code': '1400', 'name': 'سلف الموظفين', 'account_type': 'asset', 'is_system': 1},
      {'code': '1500', 'name': 'العهد', 'account_type': 'asset', 'is_system': 1},
      {'code': '2100', 'name': 'دفعات مقدمة من العملاء', 'account_type': 'liability', 'is_system': 1},
      {'code': '2200', 'name': 'مستحقات الموظفين', 'account_type': 'liability', 'is_system': 1},
      {'code': '2300', 'name': 'مستحقات الشريك', 'account_type': 'liability', 'is_system': 1},
      {'code': '2400', 'name': 'صناديق التشغيل', 'account_type': 'liability', 'is_system': 1},
      {'code': '2500', 'name': 'رواتب مستحقة', 'account_type': 'liability', 'is_system': 1},
      {'code': '3100', 'name': 'رأس المال', 'account_type': 'equity', 'is_system': 1},
      {'code': '3200', 'name': 'الأرباح المحتجزة', 'account_type': 'equity', 'is_system': 1},
      {'code': '4100', 'name': 'إيرادات بيع المياه', 'account_type': 'revenue', 'is_system': 1},
      {'code': '4200', 'name': 'إيرادات أخرى', 'account_type': 'revenue', 'is_system': 1},
      {'code': '5400', 'name': 'إيرادات غير موزعة (مؤقت)', 'account_type': 'revenue', 'is_system': 1},
      {'code': '5100', 'name': 'تكاليف التوزيع - موظفو التعبئة', 'account_type': 'expense', 'is_system': 1},
      {'code': '5110', 'name': 'تكاليف التوزيع - موظفو الماطور', 'account_type': 'expense', 'is_system': 1},
      {'code': '5120', 'name': 'نصيب الشريك (تكلفة توزيع)', 'account_type': 'expense', 'is_system': 1},
      {'code': '5130', 'name': 'مخصص الماطور والتشغيل والصيانة', 'account_type': 'expense', 'is_system': 1},
      {'code': '5200', 'name': 'الرواتب والأجور', 'account_type': 'expense', 'is_system': 1},
      {'code': '5300', 'name': 'مصروفات تشغيلية', 'account_type': 'expense', 'is_system': 1},
    ];
    for (final a in accounts) {
      await db.insert('chart_of_accounts', a);
    }
  }

  static Future<void> _seedSettings(DatabaseExecutor db) async {
    final settings = {
      'default_price_per_1000l': '2300',
      'currency': 'YER',
      'currency_symbol': 'ريال',
      'company_name': 'سقياك لدارك',
      'invoice_prefix': 'INV-',
      'payment_prefix': 'REC-',
      'payout_prefix': 'PAY-',
      'expense_prefix': 'EXP-',
      'revenue_prefix': 'REV-',
      'app_version': '1.0.0',
    };
    for (final entry in settings.entries) {
      await db.insert('app_settings', {
        'key': entry.key,
        'value': entry.value,
      });
    }
  }

  static Future<void> _seedOperatingFunds(DatabaseExecutor db) async {
    final funds = [
      {'name': 'صندوق الماطور', 'fund_type': 'motor', 'balance': 0},
      {'name': 'صندوق التشغيل', 'fund_type': 'operation', 'balance': 0},
      {'name': 'صندوق الصيانة', 'fund_type': 'maintenance', 'balance': 0},
    ];
    for (final f in funds) {
      await db.insert('operating_funds', f);
    }
  }

  static Future<void> _seedBasicLookups(DatabaseExecutor db) async {
    await db.insert('areas', {'name': 'المنطقة الرئيسية'});
    await db.insert('service_types', {'name': 'تعبئة مياه'});
    await db.insert('service_types', {'name': 'توصيل مياه'});
  }

  static Future<void> _seedDefaultPrice(DatabaseExecutor db) async {
    final today = DateTime.now().toIso8601String().substring(0, 10);
    await db.insert('price_list', {
      'service_type_id': 1,
      'area_id': 1,
      'price_per_1000l': 2300,
      'effective_from': today,
    });
  }

  static Future<void> _seedAdminUser(DatabaseExecutor db) async {
    const username = 'admin';
    const password = 'admin123';
    const salt = 'saqyak_v1_salt';
    final hash = sha256.convert(utf8.encode('$salt:$password')).toString();

    final adminRole = await db.query(
      'roles',
      where: 'name = ?',
      whereArgs: ['admin'],
      limit: 1,
    );
    final roleId = adminRole.first['id'] as int;

    await db.insert('users', {
      'username': username,
      'password_hash': hash,
      'salt': salt,
      'full_name': 'المدير العام',
      'role_id': roleId,
      'is_active': 1,
    });
  }
}