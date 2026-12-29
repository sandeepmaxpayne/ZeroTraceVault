package com.zerotrace.vault.core.crypto

import com.zerotrace.vault.core.security.RamZeroizer
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Generates and validates a 12-word vault recovery phrase for cross-device VMK recovery
 * (Blueprint v4 Section 9C).
 *
 * Note: Uses a compact embedded 256-word dictionary (11 data words = 88 bits + 1 SHA-256
 * checksum word = 8 bits -> total 12 words) stretched via Argon2id / HKDF. Replace WORDLIST
 * with the full 2048-word BIP-39 English list in res/raw if external wallet interop is needed.
 */
object RecoveryPhraseGenerator {
    private val WORDLIST: List<String> = listOf(
        "anchor","alpine","amber","anvil","apple","apron","arbor","arc","arctic","arrow",
        "aspen","atlas","atom","audio","autumn","axis","badge","bamboo","banner","basalt",
        "beacon","berry","birch","blade","bloom","board","boulder","branch","breeze","brick",
        "bridge","bronze","brook","bubble","bucket","cabin","cactus","canyon","canvas","carbon",
        "carpet","castle","cedar","cello","chalk","chart","cherry","chest","cipher","circle",
        "citadel","clay","cliff","clock","cloud","clover","cobalt","coffee","comet","compass",
        "copper","coral","cotton","cradle","crane","creek","crest","crown","crystal","cube",
        "current","dagger","daisy","dawn","delta","desert","diamond","dusk","eagle","echo",
        "ember","emerald","engine","enigma","epoch","falcon","feather","fern","fiber","field",
        "filter","fjord","flame","flint","flora","flute","focus","forest","forge","fossil",
        "fountain","frost","galaxy","garden","garnet","gate","geyser","glacier","glass","globe",
        "granite","grape","gravel","grove","guard","harbor","haven","hawk","hazel","hearth",
        "helium","heron","horizon","iceberg","indigo","ink","iris","island","ivory","jacket",
        "jasper","jewel","journey","juniper","karma","kernel","kettle","key","kingdom","kite",
        "knight","lagoon","lantern","larch","laser","lattice","laurel","ledger","lemon","lens",
        "lichen","light","linen","lotus","lumen","lunar","magnet","maple","marble","meadow",
        "melon","memory","mesa","metal","meteor","mica","mirror","mist","monarch","moon",
        "moss","motion","nebula","nectar","needle","nest","nickel","north","nova","oak",
        "oasis","ocean","ochre","olive","onyx","opal","orbit","orchid","origin","osprey",
        "otter","oxygen","paddle","palace","palm","panther","paper","parcel","path","pebble",
        "pepper","petal","photon","piano","pillow","pine","pixel","planet","plaza","plume",
        "pocket","polar","poplar","portal","prism","pulse","quartz","quiver","radar","radius",
        "raven","realm","reed","relay","ridge","ripple","river","robin","rocket","rose",
        "ruby","runway","saffron","sage","sail","salmon","sand","sapphire","saturn","scale",
        "scarf","scroll","sector","seed","shadow","shell","shield","shore","signal","silver",
        "sketch","slate","smoke","snow","solar","spark","sphere","spice","spiral","spring"
    ).also { check(it.size == 256) }

    private val WORD_TO_INDEX: Map<String, Int> = WORDLIST.withIndex().associate { (i, w) -> w to i }

    fun generate12Words(): List<String> {
        val entropy = ByteArray(11)
        SecureRandom().nextBytes(entropy)
        val checksum = MessageDigest.getInstance("SHA-256").digest(entropy)[0]
        val words = ArrayList<String>(12)
        for (b in entropy) {
            words.add(WORDLIST[b.toInt() and 0xFF])
        }
        words.add(WORDLIST[checksum.toInt() and 0xFF])
        RamZeroizer.zero(entropy)
        return words
    }

    fun normalizeAndValidate(rawInput: String): List<String>? {
        val tokens = rawInput.trim().lowercase().split(Regex("\\s+")).filter { it.isNotBlank() }
        if (tokens.size != 12) return null
        val bytes = ByteArray(12)
        for (i in 0 until 12) {
            val idx = WORD_TO_INDEX[tokens[i]] ?: return null
            bytes[i] = idx.toByte()
        }
        val entropy = bytes.copyOfRange(0, 11)
        val expectedChecksum = MessageDigest.getInstance("SHA-256").digest(entropy)[0]
        val valid = (expectedChecksum == bytes[11])
        RamZeroizer.zero(bytes)
        RamZeroizer.zero(entropy)
        return if (valid) tokens else null
    }

    fun phraseToChars(words: List<String>): CharArray {
        return words.joinToString(" ") { it.trim().lowercase() }.toCharArray()
    }
}
