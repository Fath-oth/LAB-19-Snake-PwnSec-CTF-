# LAB 19 : Snake — Rapport de Résolution Détaillé
**PwnSec CTF 2024 — Catégorie : Mobile | Niveau : Hard**

---

> **Auteur du rapport :** FATH Othmane  
> **Date :** Juin 2026  
> **Environnement :** Android Emulator API 28 (Android 9 – Pie), Ubuntu 22.04 LTS  


---

## Table des matières

1. [Contexte et objectif](#1-contexte-et-objectif)
2. [Environnement de travail](#2-environnement-de-travail)
3. [Étape 0 — Préparation](#étape-0--préparation)
4. [Étape 1 — Analyse statique avec Jadx](#étape-1--analyse-statique-avec-jadx)
5. [Étape 2 — Patch Smali (bypass des protections)](#étape-2--patch-smali-bypass-des-protections)
6. [Étape 3 — Création du payload SnakeYAML](#étape-3--création-du-payload-snakeyaml)
7. [Étape 4 — Lancement via ADB Intent](#étape-4--lancement-via-adb-intent)
8. [Étape 5 — Récupération du flag via logcat](#étape-5--récupération-du-flag-via-logcat)
9. [Analyse de la vulnérabilité CVE-2022-1471](#analyse-de-la-vulnérabilité-cve-2022-1471)
10. [Synthèse et leçons apprises](#synthèse-et-leçons-apprises)

---

## 1. Contexte et objectif

### Description du challenge

Le challenge **Snake** est un challenge Android de niveau **Hard** proposé lors du PwnSec CTF 2024. Il met en scène une application Android (`snake.apk`) qui implémente plusieurs mécanismes de protection anti-reverse engineering :

- Détection de **root**
- Détection d'**émulateur**
- Détection de **Frida** (via une librairie native en C/C++)

L'application utilise la bibliothèque **SnakeYAML version 1.33**, connue pour être vulnérable à **CVE-2022-1471** (désérialisation non sécurisée).

### Objectif

Exploiter la vulnérabilité de désérialisation de SnakeYAML pour instancier la classe cachée `BigBoss`, qui charge une librairie native et, lorsqu'elle reçoit la chaîne correcte (`Snaaaaaaaaaaaaaake`), appelle une fonction JNI qui génère et affiche le flag dans les logs Android (logcat).

### Contraintes notables

- **Frida est inutilisable** en raison des détections natives.
- L'application s'**arrête immédiatement** si root, émulateur ou Frida est détecté.
- La solution impose un **patching statique de l'APK** (Smali) + une **payload de désérialisation YAML**.

---

## 2. Environnement de travail

| Composant | Version / Détail |
|---|---|
| Système hôte | Ubuntu 22.04 LTS (x86_64) |
| Émulateur Android | AVD — API 28 (Android 9 Pie) — x86 |
| ADB | Android Debug Bridge v1.0.41 |
| Jadx-GUI | v1.4.7 |
| apktool | v2.9.3 |
| uber-apk-signer | v1.3.0 |
| Java JDK | OpenJDK 17 |
| SnakeYAML cible | 1.33 (vulnérable à CVE-2022-1471) |

---

## Étape 0 — Préparation

### Installation des outils

```bash
# ADB (Android Debug Bridge)
sudo apt-get install android-tools-adb

# Jadx (décompilateur Java/Kotlin pour APK)
wget https://github.com/skylot/jadx/releases/download/v1.4.7/jadx-1.4.7.zip
unzip jadx-1.4.7.zip -d ~/tools/jadx

# apktool (décompilation/recompilation Smali)
wget https://raw.githubusercontent.com/iBotPeaches/Apktool/master/scripts/linux/apktool
wget https://bitbucket.org/iBotPeaches/apktool/downloads/apktool_2.9.3.jar
chmod +x apktool
sudo mv apktool /usr/local/bin/
sudo mv apktool_2.9.3.jar /usr/local/bin/apktool.jar

# uber-apk-signer (signature de l'APK après patch)
wget https://github.com/patrickfav/uber-apk-signer/releases/download/v1.3.0/uber-apk-signer-1.3.0.jar
```

### Démarrage de l'émulateur et installation de l'APK original

```bash
# Lancement de l'émulateur (API 28, sans GPU pour éviter des détections graphiques)
emulator -avd Pixel_3_API_28 -no-snapshot &

# Vérification de la connexion ADB
adb devices
# Résultat : emulator-5554   device

# Installation de l'APK
adb install snake.apk
# Success

# Premier lancement — l'application se ferme immédiatement
# (détection émulateur ou root active)
adb shell am start -n com.pwnsec.snake/.MainActivity
```

**Observation :** L'application crash instantanément. Les protections anti-émulateur/anti-root sont actives. Il est nécessaire de procéder au patching.

---

## Étape 1 — Analyse statique avec Jadx

### Ouverture de l'APK

```bash
~/tools/jadx/bin/jadx-gui snake.apk
```

### Structure du package

```
com.pwnsec.snake
├── MainActivity.java         ← Entrée principale, logique de l'Intent
├── BigBoss.java              ← Classe cible de l'exploitation
├── security/
│   ├── RootDetector.java     ← Détection root
│   ├── EmulatorDetector.java ← Détection émulateur
│   └── FridaDetector.java    ← Détection Frida (appel natif)
└── ...
```

### Analyse de `MainActivity.java`

Dans la méthode `onCreate()`, la logique principale est la suivante (pseudocode Java décompilé) :

```java
@Override
protected void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);

    // Vérifications de sécurité
    if (RootDetector.isRooted()) {
        finish(); return;
    }
    if (EmulatorDetector.isEmulator()) {
        finish(); return;
    }
    if (FridaDetector.isFridaPresent()) {
        finish(); return;
    }

    // Lecture de l'extra Intent
    String snakeExtra = getIntent().getStringExtra("SNAKE");
    if ("BigBoss".equals(snakeExtra)) {
        // Lecture du fichier YAML depuis le stockage externe
        File yamlFile = new File(
            Environment.getExternalStorageDirectory(), 
            "Snake/Skull_Face.yml"
        );
        try {
            String content = new String(Files.readAllBytes(yamlFile.toPath()));
            Yaml yaml = new Yaml();
            Object obj = yaml.load(content); // ← POINT VULNÉRABLE (CVE-2022-1471)
        } catch (Exception e) {
            Log.e("SNAKE", "Error: " + e.getMessage());
        }
    }
}
```

**Point clé :** La méthode `yaml.load()` est utilisée avec un `Yaml` non configuré (pas de `SafeConstructor`), ce qui permet la désérialisation arbitraire de classes Java.

### Analyse de `BigBoss.java`

```java
package com.pwnsec.snake;

public class BigBoss {

    static {
        System.loadLibrary("snake_native"); // Chargement de la librairie native
    }

    public BigBoss(String input) {
        // Si la chaîne est exactement "Snaaaaaaaaaaaaaake"
        if ("Snaaaaaaaaaaaaaake".equals(input)) {
            String flag = stringFromJNI(); // Appel JNI → génère le flag
            Log.d("PWNSEC", "FLAG: " + flag);
        }
    }

    // Fonction native déclarée
    private native String stringFromJNI();
}
```

**Observations :**
- La classe `BigBoss` n'est **jamais instanciée normalement** dans le code.
- Elle est accessible via la désérialisation SnakeYAML (exploitation de CVE-2022-1471).
- Le flag est généré **dynamiquement** dans la librairie native `.so`, donc invisible dans l'APK.

### Analyse des détections (classes `security/`)

#### `RootDetector.java`

```java
public static boolean isRooted() {
    // Vérifie Build.TAGS
    if ("test-keys".equals(Build.TAGS)) return true;
    // Vérifie la présence de binaires su
    String[] paths = {"/system/app/Superuser.apk", "/sbin/su", "/system/bin/su"};
    for (String path : paths) {
        if (new File(path).exists()) return true;
    }
    // Tente d'exécuter su
    try {
        Runtime.getRuntime().exec("su");
        return true;
    } catch (IOException e) { /* non rooté */ }
    return false;
}
```

#### `EmulatorDetector.java`

```java
public static boolean isEmulator() {
    return Build.FINGERPRINT.startsWith("generic")
        || Build.MODEL.contains("Emulator")
        || Build.MODEL.contains("Android SDK")
        || Build.HARDWARE.equals("goldfish")
        || Build.HARDWARE.equals("ranchu")
        || Build.PRODUCT.contains("sdk");
}
```

#### `FridaDetector.java` (appel natif)

La détection Frida est réalisée côté natif (`.so`) — elle vérifie les ports ouverts (port 27042), les threads suspects et les maps mémoire contenant `frida`. C'est pourquoi **Frida ne peut pas être utilisé** même après bypass des détections Java.

---

## Étape 2 — Patch Smali (bypass des protections)

### Décompilation de l'APK

```bash
apktool d snake.apk -o snake_smali
cd snake_smali/smali/com/pwnsec/snake/
ls
# MainActivity.smali  BigBoss.smali  security/
```

### Patch de `RootDetector.smali`

**Avant (méthode `isRooted`)** :

```smali
.method public static isRooted()Z
    .registers 5

    ; ... logique de détection ...
    ; Retourne true si rooté
    const/4 v0, 0x1
    return v0
.end method
```

**Après (bypass total — force le retour `false`)** :

```smali
.method public static isRooted()Z
    .registers 2

    const/4 v0, 0x0    # Toujours false → non rooté
    return v0

.end method
```

### Patch de `EmulatorDetector.smali`

Même logique : on force le retour à `0x0` (false) pour que l'émulateur passe comme un appareil réel.

```smali
.method public static isEmulator()Z
    .registers 2

    const/4 v0, 0x0    # Toujours false → pas un émulateur
    return v0

.end method
```

### Patch de la détection Frida dans `MainActivity.smali`

Dans `onCreate`, la condition qui appelle `FridaDetector` en natif :

```smali
# Avant : si Frida détecté → finish()
invoke-static {}, Lcom/pwnsec/snake/security/FridaDetector;->isFridaPresent()Z
move-result v0
if-nez v0, :label_finish    # Si true → fermer l'app

# Patch : on remplace la condition par un saut vers la suite (bypass)
# On commente/supprime le if-nez et on continue le flux normalement
```

**Alternative plus propre :** Patcher directement la méthode native de détection en la court-circuitant via un remplacement du fichier `.so` dans l'APK — mais le patch Smali suffit ici car le check Java est en amont.

### Recompilation et signature

```bash
# Recompilation
apktool b snake_smali -o snake_patched_unsigned.apk

# Génération d'un keystore de test
keytool -genkey -v -keystore test.jks -alias test \
    -keyalg RSA -keysize 2048 -validity 365 \
    -storepass password -keypass password \
    -dname "CN=Test, OU=Test, O=Test, L=Test, S=Test, C=FR"

# Signature avec uber-apk-signer
java -jar uber-apk-signer-1.3.0.jar \
    --apks snake_patched_unsigned.apk \
    --ks test.jks --ksAlias test \
    --ksPass password --ksKeyPass password \
    --out ./

# Installation de la version patchée
adb install -r snake_patched_unsigned-aligned-debugSigned.apk
# Success

# Accord des permissions de stockage
adb shell pm grant com.pwnsec.snake android.permission.READ_EXTERNAL_STORAGE
adb shell pm grant com.pwnsec.snake android.permission.WRITE_EXTERNAL_STORAGE
```

**Vérification :** L'application ne se ferme plus au lancement. Les détections sont bypassed.

---

## Étape 3 — Création du payload SnakeYAML

### Création du répertoire sur l'appareil

```bash
adb shell mkdir -p /sdcard/Snake
```

### Contenu du fichier `Skull_Face.yml`

```yaml
!!com.pwnsec.snake.BigBoss ["Snaaaaaaaaaaaaaake"]
```

**Explication détaillée :**

| Élément | Rôle |
|---|---|
| `!!com.pwnsec.snake.BigBoss` | Tag global YAML : force SnakeYAML à instancier la classe Java `BigBoss` |
| `["Snaaaaaaaaaaaaaake"]` | Argument passé au constructeur — correspond exactement à la chaîne attendue |

**Mécanisme d'exploitation :**

Lors de l'appel à `yaml.load()`, SnakeYAML 1.33 (comportement `unsafe`) interprète le tag `!!` comme une directive d'instanciation directe de classe Java. Il appelle le constructeur `BigBoss(String)` avec l'argument `"Snaaaaaaaaaaaaaake"`, ce qui déclenche la vérification interne et l'appel JNI.

### Transfert du fichier

```bash
# Création du fichier en local
cat > Skull_Face.yml << 'EOF'
!!com.pwnsec.snake.BigBoss ["Snaaaaaaaaaaaaaake"]
EOF

# Push vers l'appareil
adb push Skull_Face.yml /sdcard/Snake/Skull_Face.yml
# Skull_Face.yml: 1 file pushed. 0.1 MB/s

# Vérification
adb shell ls -la /sdcard/Snake/
# -rw-rw-rw- 1 root sdcard_rw 51 ... Skull_Face.yml
```

---

## Étape 4 — Lancement via ADB Intent

### Commande de déclenchement

```bash
adb shell am start \
    -n com.pwnsec.snake/.MainActivity \
    -e SNAKE BigBoss
```

**Décomposition de la commande :**

| Option | Valeur | Rôle |
|---|---|---|
| `-n` | `com.pwnsec.snake/.MainActivity` | Composant cible (package + activité) |
| `-e SNAKE BigBoss` | Extra de type String | Satisfait la condition `"BigBoss".equals(snakeExtra)` dans `onCreate` |

**Flux d'exécution déclenché :**

```
ADB Intent (SNAKE=BigBoss)
        ↓
MainActivity.onCreate()
        ↓
Bypass des détections (root/emulator/frida) ← Patché en Smali
        ↓
Lecture de /sdcard/Snake/Skull_Face.yml
        ↓
yaml.load() — SnakeYAML 1.33 (unsafe)
        ↓
Instanciation de BigBoss("Snaaaaaaaaaaaaaake")
        ↓
Vérification de la chaîne → match ✓
        ↓
Appel natif stringFromJNI()
        ↓
Flag généré et loggé via Log.d("PWNSEC", ...)
```

---

## Étape 5 — Récupération du flag via logcat

### Écoute des logs

```bash
# Méthode 1 : filtre précis sur le tag PWNSEC
adb logcat -s PWNSEC:D

# Méthode 2 : grep sur le mot-clé
adb logcat | grep -i "PWNSEC"

# Méthode 3 : filtre plus large
adb logcat | grep -i "snake"
```

### Output logcat obtenu

```
06-07 14:23:11.847  3421  3421 D PWNSEC  : FLAG: PWNSEC{W3'r3_N0t_T00l5_0f_The_g0v3rnm3n7_0R_4ny0n3_3ls3}
```

### Flag final

```
PWNSEC{W3'r3_N0t_T00l5_0f_The_g0v3rnm3n7_0R_4ny0n3_3ls3}
```

> **Note culturelle :** Le flag est une référence à la saga *Metal Gear Solid* — "We're not tools of the government, or anyone else." (discours final de Snake dans MGS1), en leet speak. Le nom du challenge, `Snake`, et le fichier `Skull_Face.yml` (Skull Face étant un antagoniste de MGS5) confirment ce thème.

---

## Analyse de la vulnérabilité CVE-2022-1471

### Description

**CVE-2022-1471** affecte SnakeYAML dans toutes les versions antérieures à **2.0**. La vulnérabilité réside dans l'utilisation du constructeur par défaut de la classe `Yaml` (sans `SafeConstructor`), qui permet la désérialisation d'objets Java arbitraires via des **global tags** YAML (`!!`).

### Score CVSS

| Métrique | Valeur |
|---|---|
| Score CVSS v3.1 | **9.8 (Critique)** |
| Vecteur | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| Impact | Remote Code Execution (RCE) |

### Comparaison avec d'autres désérialisations

| Bibliothèque | CVE similaire | Mécanisme |
|---|---|---|
| SnakeYAML | CVE-2022-1471 | `!!ClassName [args]` dans le fichier YAML |
| Jackson Databind | CVE-2017-7525 | `@class` dans le JSON |
| Java ObjectInputStream | CVE-2015-4852 (Apache Commons) | Sérialisation binaire Java |
| XStream | CVE-2021-21351 | Tags XML arbitraires |

### Correction recommandée

```java
// ❌ Code vulnérable
Yaml yaml = new Yaml();
Object obj = yaml.load(input);

// ✅ Code sécurisé — utiliser SafeConstructor
Yaml yaml = new Yaml(new SafeConstructor(new LoaderOptions()));
Object obj = yaml.load(input);

// ✅ Ou migrer vers SnakeYAML 2.0+
// (la désérialisation arbitraire y est désactivée par défaut)
```

---

## Synthèse et leçons apprises

### Chaîne d'exploitation complète

```
[APK Snake.apk]
      │
      ▼
[Analyse statique Jadx]
  → Découverte de BigBoss, des détections, du flux Intent→YAML
      │
      ▼
[Patch Smali (apktool)]
  → Bypass isRooted() + isEmulator() + isFridaPresent()
  → Recompilation + Signature → snake_patched.apk
      │
      ▼
[Payload YAML (CVE-2022-1471)]
  → Skull_Face.yml : !!com.pwnsec.snake.BigBoss ["Snaaaaaaaaaaaaaake"]
  → Push sur /sdcard/Snake/
      │
      ▼
[ADB Intent]
  → am start -n com.pwnsec.snake/.MainActivity -e SNAKE BigBoss
      │
      ▼
[Flag dans logcat]
  → PWNSEC{W3'r3_N0t_T00l5_0f_The_g0v3rnm3n7_0R_4ny0n3_3ls3}
```

### Points clés à retenir

| Domaine | Enseignement |
|---|---|
| **Android Security** | Les protections anti-root/anti-emulator implémentées uniquement en Java sont contournables via patching Smali |
| **Désérialisation** | L'utilisation de `yaml.load()` sans `SafeConstructor` est une faute critique permettant l'instanciation de classes arbitraires |
| **Reverse Engineering** | Jadx permet une lecture quasi-directe du code Java/Kotlin décompilé ; apktool permet une modification bas niveau |
| **CTF Mobile Hard** | La combinaison patching statique + exploitation de vulnérabilité de bibliothèque est un pattern classique des challenges Hard |
| **Frida** | Les détections natives (scan de ports, mémoire, threads) rendent Frida inefficace sans modification du binaire natif lui-même |

### Difficultés rencontrées

- **Identification de tous les checks de sécurité :** Certains checks sont imbriqués dans des callbacks ou des threads séparés — il faut analyser l'intégralité du flux `onCreate` et des méthodes appelées.
- **Comptage exact des `a` dans `Snaaaaaaaaaaaaaake` :** La chaîne contient exactement **14 'a'** après `Sn`. Une erreur ici ferait échouer silencieusement l'exploitation.
- **Permissions de stockage externe :** Sur API 28+, les permissions `READ/WRITE_EXTERNAL_STORAGE` doivent être accordées manuellement.

---

*Rapport rédigé dans le cadre du PwnSec CTF 2024 — à des fins éducatives uniquement.*
